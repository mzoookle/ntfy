package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
	"heckel.io/ntfy/v2/user"
)

func TestProxyAccountAndAutoSubscribe(t *testing.T) {
	forEachBackend(t, func(t *testing.T, databaseURL string) {
		c := newTestConfigWithAuthFile(t, databaseURL)
		c.BehindProxy = true
		c.ProxyTrustedPrefixes = []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}
		c.AuthHeaderUser = "X-Forwarded-User"
		c.AuthHeaderRole = "X-Forwarded-Groups"
		c.AuthHeaderMappings = map[string]user.Role{"ntfy": user.RoleAdmin}
		c.AuthDefault = user.PermissionDenyAll
		c.AutoSubscribe = []string{"alerts", "announcements"}
		c.AuthAccess = map[string][]*user.Grant{"alice": {{TopicPattern: "alerts", Permission: user.PermissionRead, Provisioned: true}}}
		s := newTestServer(t, c)
		u, err := s.userManager.User("alice")
		require.NoError(t, err)
		require.NotEmpty(t, u.ID)
		require.NotNil(t, u.Billing)
		_, err = s.userManager.Authenticate("alice", "")
		require.Error(t, err)

		r := httptest.NewRequest(http.MethodGet, "/v1/account", nil)
		r.RemoteAddr = "192.0.2.1:1234"
		r.Header.Set(c.AuthHeaderUser, "alice")
		r.Header.Add(c.AuthHeaderRole, "other")
		r.Header.Add(c.AuthHeaderRole, "users, ntfy")
		get := func() *apiAccountResponse {
			w := httptest.NewRecorder()
			s.handle(w, r.Clone(r.Context()))
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			var account apiAccountResponse
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &account))
			return &account
		}
		account := get()
		require.Equal(t, "admin", account.Role)
		require.Equal(t, c.AutoSubscribe, account.AutoSubscribe)
		r.Header.Del(c.AuthHeaderRole)
		account = get()
		require.Equal(t, "user", account.Role)
		require.Equal(t, []string{"alerts"}, account.AutoSubscribe)
		r.SetBasicAuth("alice", "bad")
		_, _, err = s.maybeAuthenticate(r)
		require.Error(t, err)
		r.Header.Del("Authorization")
		r.Header.Set(c.AuthHeaderUser, "unknown")
		_, err = s.authenticateHeaderUser(r)
		require.Error(t, err)
		r.Header.Set(c.AuthHeaderUser, "alice")
		r.RemoteAddr = "192.0.2.2:1234"
		r.Header.Set("X-Forwarded-For", "192.0.2.1")
		_, err = s.authenticateHeaderUser(r)
		require.Error(t, err)
		r.Header.Del(c.AuthHeaderUser)
		require.Empty(t, get().AutoSubscribe)
	})
}
