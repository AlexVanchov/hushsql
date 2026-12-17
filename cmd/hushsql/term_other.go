//go:build !linux

package main

import (
	"fmt"
	"os"
)

// noEcho cannot switch echo off here; it says so instead.
func noEcho(*os.File) func() {
	fmt.Fprint(os.Stderr, "(input is visible on this platform; pipe the password in instead) ")
	return func() {}
}
