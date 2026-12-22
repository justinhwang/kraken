// Copyright (c) 2016-2026 Uber Technologies, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

// authorize sends a token request to realm through a new token handler. With
// oauth set, the handler has a refresh token and uses the OAuth POST request.
func authorize(t *testing.T, realm string, oauth bool) error {
	t.Helper()
	opts := TokenHandlerOptions{
		Scopes: []Scope{RepositoryScope{Repository: "foo/bar", Actions: []string{"pull"}}},
	}
	if oauth {
		opts.Credentials = &testCredentialStore{
			refreshTokens: map[string]string{"test": "refresh"},
		}
	}
	h := NewTokenHandlerWithOptions(opts)
	req := mustNewRequest(t, http.MethodGet, "http://registry.test/v2/")
	return h.AuthorizeRequest(req, map[string]string{"realm": realm, "service": "test"})
}

func TestTokenRequestRedirect(t *testing.T) {
	tests := []struct {
		desc   string
		oauth  bool
		method string
		code   int
	}{
		{"get with 302", false, http.MethodGet, http.StatusFound},
		{"oauth post with 307", true, http.MethodPost, http.StatusTemporaryRedirect},
	}
	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			require := require.New(t)

			token := func(w http.ResponseWriter, r *http.Request) {
				if r.Method != test.method {
					http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
					return
				}
				_, err := w.Write([]byte(`{"token":"t","access_token":"t"}`))
				require.NoError(err)
			}
			other := httptest.NewServer(http.HandlerFunc(token))
			defer other.Close()

			mux := http.NewServeMux()
			mux.HandleFunc("/token", token)
			mux.Handle("/same", http.RedirectHandler("/token", test.code))
			mux.Handle("/other", http.RedirectHandler(other.URL+"/token", test.code))
			realm := httptest.NewServer(mux)
			defer realm.Close()

			require.NoError(authorize(t, realm.URL+"/same", test.oauth))

			err := authorize(t, realm.URL+"/other", test.oauth)
			require.ErrorContains(err, "refusing authentication redirect")
		})
	}
}

func TestTokenRequestErrorHasStatus(t *testing.T) {
	realm := httptest.NewServer(http.NotFoundHandler())
	defer realm.Close()

	err := authorize(t, realm.URL+"/token", false)
	require.ErrorContains(t, err, "404 Not Found")
}
