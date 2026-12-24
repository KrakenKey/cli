package cert

import "os"

// copyOwner does nothing on Windows: files inherit access from their folder.
func copyOwner(*os.File, os.FileInfo) error { return nil }
