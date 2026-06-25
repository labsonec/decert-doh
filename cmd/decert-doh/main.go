// Command decert-doh is the DoH (DNS over HTTPS) server entry point.
//
// main is a thin wrapper: it parses the -c flag for the config path and
// delegates the entire server lifecycle (config load, in-memory cert load,
// resolver build, HTTPS+HTTP/2 serving, graceful shutdown) to internal/app.
package main

import (
	"flag"
	"os"

	"decert-doh/internal/app"
)

func main() {
	configPath := flag.String("c", "./config.yaml", "path to config file")
	flag.Parse()

	os.Exit(app.Run(*configPath))
}
