// Loads the installed libhkdfguard.so.1 through the Go binding's own loader,
// which verifies it first: its path, the version it states in its note, and
// its dependencies. packaging/build-overlay.sh builds this inside the
// binding's native module, and consumer-test.sh runs it.
package main

import (
	"fmt"
	"os"

	"github.com/runsecure/hkdfguard-go/native"
)

func main() {
	const want = native.CapabilityAead | native.CapabilitySecrets | native.CapabilityHardening | native.CapabilityWrapped
	got, err := native.LibraryCapabilities()
	if err != nil {
		fmt.Fprintln(os.Stderr, "the Go binding refuses the library:", err)
		os.Exit(1)
	}
	if !got.Has(want) {
		fmt.Fprintf(os.Stderr, "the Go binding finds only %v in the library; expected %v\n", got, want)
		os.Exit(1)
	}
	fmt.Println("the Go binding loads the library:", got)
}
