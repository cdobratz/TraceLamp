package main

import "os/exec"

func run() {
	// tracelamp:ignore tracelamp/shell-execution
	exec.Command("az", "account", "show").Run()
	exec.Command("aws").Run()
}

func runBlock() {
	/* tracelamp:ignore tracelamp/shell-execution */
	exec.Command("az", "group", "list").Run()
}
