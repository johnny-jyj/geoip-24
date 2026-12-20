package main

import (
	"fmt"
	"os"

	"github.com/johnny-jyj/geoip-24/internal/pipeline"
)

func main() {
	opt := pipeline.Options{
		DataDir: getenv("GEOIP24_DATA", "data"),
		OutDir:  getenv("GEOIP24_OUT", "out"),
		UA:      getenv("GEOIP24_UA", "geoip-24/0.1 (https://github.com/johnny-jyj/geoip-24; contact=johnnyjyj@126.com)"),
	}
	if err := pipeline.Run(opt); err != nil {
		fmt.Fprintf(os.Stderr, "extract failed: %v\n", err)
		os.Exit(1)
	}
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
