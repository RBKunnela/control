//go:build !unix

package main

import "io/fs"

// ownerText says the owner is unknown on a platform without uids.
func ownerText(string) string { return "a file whose owner this platform does not say" }

// ownedByCaller is false on a platform without uids.
func ownedByCaller(fs.FileInfo) bool { return false }
