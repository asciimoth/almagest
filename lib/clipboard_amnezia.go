//go:build !wasm

package almagest

import amnezianodes "github.com/asciimoth/almagest/lib/amnezia"

func sanitizeAmneziaClipboard(data string) string {
	return amnezianodes.SanitizeClipboard(data)
}
