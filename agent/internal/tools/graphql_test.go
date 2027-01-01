package tools

import (
	"strings"
	"testing"
)

func TestGraphQLLeads(t *testing.T) {
	leads := graphqlLeads([]string{
		"https://acme.test/graphql?token=SECRET1",
		"https://acme.test/api?query=%7Bviewer%7Bid%7D%7D&operationName=Me",
		"https://acme.test/about",
		"https://acme.test/search?q=graphql",
	}, "const c = new ApolloClient({uri:'/graphql'}); const q = gql`query GetUser { user { id } }`")
	joined := strings.Join(leads, "\n")
	for _, want := range []string{"acme.test/graphql?token={token}", "GraphQL parameters", "Apollo", "query GetUser"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "SECRET1") || strings.Contains(joined, "about") {
		t.Errorf("secret or noise leaked:\n%s", joined)
	}
}

func TestGraphQLBodyAndAnswer(t *testing.T) {
	note := graphqlFromRequest("POST", "https://acme.test/graphql",
		`[{"query":"mutation UpdateUser { updateUser { id } }","operationName":"UpdateUser","variables":{"id":"SECRET2","name":"x"}},{"query":"{ viewer { id } }"}]`,
		`{"data":{"__schema":{"types":[]}},"extensions":{"tracing":{}}}`)
	for _, want := range []string{"batched", "batching", "mutation UpdateUser", "variables id,name", "introspection", "extensions/tracing"} {
		if !strings.Contains(note, want) {
			t.Errorf("missing %q in:\n%s", want, note)
		}
	}
	if strings.Contains(note, "SECRET2") {
		t.Errorf("variable value leaked:\n%s", note)
	}
	if n := graphqlFromRequest("GET", "https://acme.test/about", "", "<html>hello</html>"); n != "" {
		t.Errorf("quiet expected, got %q", n)
	}
	form := graphqlFromRequest("POST", "https://acme.test/api", "query=%7Bviewer%7Bid%7D%7D&operationName=Me", `{"errors":[{"message":"Cannot query field x"}]}`)
	if !strings.Contains(form, "form body") || !strings.Contains(form, "cannot query field") {
		t.Errorf("form/error leads missing:\n%s", form)
	}
}
