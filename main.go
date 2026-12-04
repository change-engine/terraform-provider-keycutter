package main

import (
	"context"
	"flag"
	"log"

	"github.com/change-engine/terraform-provider-keycutter/internal/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
)

//go:generate tofu fmt -recursive ./examples/
//go:generate go run github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs generate --provider-name keycutter

var version string = "dev"

func main() {
	var debug bool

	flag.BoolVar(&debug, "debug", false, "set to true to run the provider with support for debuggers like delve")
	flag.Parse()

	err := providerserver.Serve(context.Background(), provider.New(version), providerserver.ServeOpts{
		Address: "registry.opentofu.org/change-engine/keycutter",
		Debug:   debug,
	})
	if err != nil {
		log.Fatal(err.Error())
	}
}
