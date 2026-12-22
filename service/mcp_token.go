package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
)

// mcpTokenPrefix marks a string as an IFDA MCP token at a glance -- in a
// paste, a log line, or a MCP client's config file -- the same reasoning
// GitHub/Stripe/etc. use for their own token prefixes.
const mcpTokenPrefix = "ifda_mcp_"

// generateAPIToken returns a new plaintext token: 32 random bytes (256
// bits), hex-encoded, prefixed for recognizability. The caller must hash it
// (hashAPIToken) before persisting and must show the plaintext to the user
// exactly once -- ReportDB never stores it.
func generateAPIToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return mcpTokenPrefix + hex.EncodeToString(b)
}

// hashAPIToken reduces a plaintext token to its storage/lookup form. Unlike
// auth.go's pbkdf2+salt password hash, a plain unsalted sha256 is the right
// choice here: the input already carries 256 bits of entropy from
// crypto/rand, so there is no human-guessable password space for a rainbow
// table to exploit, and a fast hash is what makes CheckAPIToken a cheap
// indexed SQL lookup instead of a per-row constant-time comparison loop.
func hashAPIToken(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}
