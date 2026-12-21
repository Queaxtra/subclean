// Command subclean is a thin alias at the module root so that
//
//	go install github.com/queaxtra/subclean@latest
//
// builds and installs the same binary as
//
//	go install github.com/queaxtra/subclean/cmd/subclean@latest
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
