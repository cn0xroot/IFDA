"""Dependency relationship graph (FR-INV, "关联图"): binaries, shared
libraries and config files, centered on the scanned target's root ("/"), in
the same "center node -> hub -> leaf" shape macknows' Graph view uses for
Apple's personal knowledge graph (you -> contact/place/app categories ->
individual people/events) -- https://github.com/sethhorsley/macknows. Here
the center is the firmware root, the hubs are its top-level directories
(reusing the byte-share breakdown firmware_meta.py already computed for the
dashboard pie chart), and the leaves are individual binaries/libraries/
config files.

Containment (root -> dir -> file) alone is just the directory tree redrawn
as a graph, so two more edge kinds carry the actual *relationships* the
feature is about: "needs" (a binary's DT_NEEDED entry resolved, by
basename, to a shared library found elsewhere in the same tree) and "reads"
(a binary's embedded strings containing the basename of a config file found
in the tree -- a heuristic, not a proof the binary opens that exact path,
but the same kind of evidence the rest of this codebase already treats as
good enough, e.g. cve.py's banner-regex component detection).
"""

from __future__ import annotations

import os

# A real firmware tree can have thousands of binaries plus many more config
# files; a force-directed layout of all of them stops being readable (or
# fast to simulate) long before that. Cap total non-hub nodes and keep the
# best-connected ones -- the isolated leaves a cap drops are, by
# construction, the ones contributing the least to the "relationships"
# this graph exists to show.
MAX_NODES = 1500


def build_dep_graph(binaries, files, dir_breakdown, target: str) -> dict:
    """``binaries``: report.binaries (BinaryInfo list). ``files``:
    report.files (FileEntry list -- already classified by kind, "config"
    included). ``dir_breakdown``: report.dir_breakdown (list of
    {"name", "bytes", "pct"} dicts, one per top-level directory)."""
    nodes: dict[str, dict] = {}
    edges: list[dict] = []

    def add_node(node_id: str, kind: str, label: str, **extra) -> None:
        if node_id not in nodes:
            d = {"id": node_id, "kind": kind, "label": label}
            d.update(extra)
            nodes[node_id] = d

    root_id = "/"
    add_node(root_id, "root", "/")

    dir_ids: dict[str, str] = {}
    for d in dir_breakdown:
        name = d.get("name", "/")
        did = "dir:" + name
        dir_ids[name] = did
        add_node(did, "dir", name, bytes=d.get("bytes", 0))
        edges.append({"source": root_id, "target": did, "kind": "contains"})

    def top_dir_of(path: str) -> str:
        rel = os.path.relpath(path, target)
        top = rel.split(os.sep, 1)[0]
        return "/" if top in ("", os.curdir) else "/" + top

    # Modern glibc blurs BinaryInfo.is_library's own ET_DYN+PT_INTERP test:
    # libc.so.6 itself carries PT_INTERP since glibc 2.34 (`./libc.so.6`
    # really does run and print a version banner), so by that test alone it
    # reads as an "executable" -- technically correct, but exactly backwards
    # for a graph whose point is showing what depends on what. Here, being
    # named in another binary's DT_NEEDED is the more relevant signal: a
    # file every other node points to belongs with the hubs, not the leaves.
    needed_basenames = {lib for b in binaries for lib in b.needed_libs}

    bin_node_id: dict[str, str] = {}
    basename_index: dict[str, list[str]] = {}
    for b in binaries:
        nid = "bin:" + b.path
        bin_node_id[b.path] = nid
        basename = os.path.basename(b.path)
        kind = "shared-lib" if (b.is_library or basename in needed_basenames) else "executable"
        add_node(nid, kind, basename, path=b.path, arch=b.arch)
        d = dir_ids.get(top_dir_of(b.path))
        if d:
            edges.append({"source": d, "target": nid, "kind": "contains"})
        basename_index.setdefault(os.path.basename(b.path), []).append(nid)

    config_node_id: dict[str, str] = {}
    config_by_basename: dict[str, list[str]] = {}
    for f in files:
        if f.kind != "config":
            continue
        nid = "cfg:" + f.path
        config_node_id[f.path] = nid
        add_node(nid, "config", os.path.basename(f.path), path=f.path)
        d = dir_ids.get(top_dir_of(f.path))
        if d:
            edges.append({"source": d, "target": nid, "kind": "contains"})
        config_by_basename.setdefault(os.path.basename(f.path), []).append(nid)

    # "needs": DT_NEEDED resolved by basename against every other binary/lib
    # actually present in this tree (there is no on-disk loader here to
    # follow DT_RPATH/DT_RUNPATH/ld.so.conf for real, and basename is right
    # often enough to be useful -- the same tradeoff cve.py's banner
    # regexes already make elsewhere in this codebase).
    for b in binaries:
        src = bin_node_id[b.path]
        for lib in b.needed_libs:
            for dst in basename_index.get(lib, []):
                if dst != src:
                    edges.append({"source": src, "target": dst, "kind": "needs"})

    # "reads": a binary's embedded strings mentioning a config file's
    # basename -- heuristic evidence it opens that file, mirroring how
    # cve.py already treats a banner string as evidence of a component
    # version without proof beyond the string match itself.
    if config_by_basename:
        for b in binaries:
            src = bin_node_id[b.path]
            seen: set[str] = set()
            for s in b.strings:
                base = os.path.basename(s)
                if base in config_by_basename and base not in seen:
                    seen.add(base)
                    for dst in config_by_basename[base]:
                        edges.append({"source": src, "target": dst, "kind": "reads"})

    truncated = False
    if len(nodes) > MAX_NODES:
        truncated = True
        degree: dict[str, int] = {}
        for e in edges:
            degree[e["source"]] = degree.get(e["source"], 0) + 1
            degree[e["target"]] = degree.get(e["target"], 0) + 1
        keep = {root_id} | set(dir_ids.values())
        budget = max(MAX_NODES - len(keep), 0)
        leaves = sorted(
            (nid for nid in nodes if nid not in keep),
            key=lambda nid: degree.get(nid, 0),
            reverse=True,
        )
        keep |= set(leaves[:budget])
        nodes = {nid: n for nid, n in nodes.items() if nid in keep}
        edges = [e for e in edges if e["source"] in nodes and e["target"] in nodes]

    return {"nodes": list(nodes.values()), "edges": edges, "truncated": truncated}
