// Command subclean audits domains for DNS and email security hygiene without
// relying on paid third-party APIs.
//
// This entry point owns process concerns: OS signal handling, wiring the CLI
// app to the real standard streams and exiting with its Unix-style exit code.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/queaxtra/subclean/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Once the first signal cancels ctx, restore the default handlers so a
	// second signal terminates the process immediately.
	go func() {
		<-ctx.Done()
		stop()
	}()

	app := cli.New()
	code := app.Run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}
