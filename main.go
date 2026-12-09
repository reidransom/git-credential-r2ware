package main

import "os"

func main() {
	helper := &Helper{
		Store:   newDefaultStore(os.Getenv),
		Browser: newDefaultBrowser(),
		Getenv:  os.Getenv,
		Stdin:   os.Stdin,
		Stdout:  os.Stdout,
		Stderr:  os.Stderr,
	}
	os.Exit(helper.run(os.Args[1:]))
}
