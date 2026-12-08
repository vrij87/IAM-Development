package migrations

import "embed"

// FS embeds all SQL migration files so the binary can apply schema upgrades deterministically.
//go:embed *.sql
var FS embed.FS
