package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/function"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
)

var _ provider.ProviderWithFunctions = &keycutterProvider{}

type keycutterProvider struct {
	version string
}

func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &keycutterProvider{version: version}
	}
}

func (p *keycutterProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "keycutter"
	resp.Version = p.version
}

func (p *keycutterProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Cuts keys, hashes and tokens from `random_bytes`. It has only functions, which are " +
			"deterministic: the randomness comes in as an argument, so the same inputs give the same output on every plan, " +
			"and nothing but the caller's own resources holds state.",
	}
}

func (p *keycutterProvider) Configure(context.Context, provider.ConfigureRequest, *provider.ConfigureResponse) {
}

func (p *keycutterProvider) DataSources(context.Context) []func() datasource.DataSource { return nil }

func (p *keycutterProvider) Resources(context.Context) []func() resource.Resource { return nil }

func (p *keycutterProvider) Functions(context.Context) []func() function.Function {
	return []func() function.Function{
		newPrivateKeyPEM,
		newPublicKeyPEM,
		newX25519PublicKey,
		newJWK,
		newPrivateJWK,
		newJWT,
		newScramSHA256,
		newPBKDF2,
	}
}
