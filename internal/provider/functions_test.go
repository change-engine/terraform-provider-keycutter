package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/function"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

const seed = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=" // RFC 8037 A.1

func run(t *testing.T, f function.Function, result attr.Value, args ...attr.Value) (attr.Value, *function.FuncError) {
	t.Helper()
	ctx := context.Background()
	var def function.DefinitionResponse
	f.Definition(ctx, function.DefinitionRequest{}, &def)
	var v function.DefinitionValidateResponse
	def.Definition.ValidateImplementation(ctx, function.DefinitionValidateRequest{FuncName: "test"}, &v)
	if v.Diagnostics.HasError() {
		t.Fatalf("invalid definition: %v", v.Diagnostics)
	}
	resp := function.RunResponse{Result: function.NewResultData(result)}
	f.Run(ctx, function.RunRequest{Arguments: function.NewArgumentsData(args)}, &resp)
	return resp.Result.Value(), resp.Error
}

func TestFunctionsDefined(t *testing.T) {
	names := map[string]bool{}
	for _, newF := range (&keycutterProvider{}).Functions(context.Background()) {
		var m function.MetadataResponse
		newF().Metadata(context.Background(), function.MetadataRequest{}, &m)
		if names[m.Name] {
			t.Errorf("%s defined twice", m.Name)
		}
		names[m.Name] = true
	}
	if len(names) != 8 {
		t.Errorf("%d functions", len(names))
	}
}

func TestRunStringAndMap(t *testing.T) {
	pem, err := run(t, newPrivateKeyPEM(), types.StringUnknown(), types.StringValue("ed25519"), types.StringValue(seed))
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.(types.String).ValueString()

	jwk, err := run(t, newJWK(), types.MapUnknown(types.StringType), types.StringValue(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	kid := jwk.(types.Map).Elements()["kid"].(types.String).ValueString()
	if kid != "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k" {
		t.Errorf("kid %s", kid)
	}

	tok, err := run(t, newJWT(), types.StringUnknown(), types.StringValue(keyPEM), types.StringValue(`{"role":"anon"}`), types.StringValue(kid))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(tok.(types.String).ValueString(), ".") != 2 {
		t.Errorf("token %s", tok)
	}
}

func TestRunNumberAndError(t *testing.T) {
	out, err := run(t, newScramSHA256(), types.StringUnknown(),
		types.StringValue("pencil"), types.StringValue("W22ZaJ0SNY7soEsUEjb6gQ=="), types.Int64Value(4096))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.(types.String).ValueString(), "SCRAM-SHA-256$4096:") {
		t.Errorf("got %s", out)
	}

	_, err = run(t, newScramSHA256(), types.StringUnknown(),
		types.StringValue("pencil"), types.StringValue("W22ZaJ0SNY7soEsUEjb6gQ=="), types.Int64Value(0))
	if err == nil || !strings.Contains(err.Text, "iterations") {
		t.Errorf("zero iterations: %v", err)
	}
}
