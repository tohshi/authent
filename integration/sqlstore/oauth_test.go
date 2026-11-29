package sqlstore_test

import (
	"testing"

	"github.com/tohshi/authent/internal/core/coretest"
	"github.com/tohshi/authent/sqlstore"
)

func TestOAuthStore(t *testing.T) {
	forEach(t, func(t *testing.T, b backend) {
		coretest.OAuth(t, newEnv(t, b).store(t, sqlstore.Config{}))
	})
}
