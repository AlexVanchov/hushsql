package deps

import (
	_ "github.com/go-mysql-org/go-mysql/server"
	_ "github.com/go-sql-driver/mysql"
	_ "github.com/pingcap/tidb/pkg/parser"
	_ "golang.org/x/crypto/chacha20poly1305"
	_ "gopkg.in/yaml.v3"
)
