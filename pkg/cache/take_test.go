package cache

import (
	"testing"
	"time"

	"github.com/gomodule/redigo/redis"
	"github.com/rafaeljusto/redigomock"
	"github.com/stretchr/testify/require"
)

func TestMemoTake(t *testing.T) {
	store := NewMemoStore("", nil)
	require.NoError(t, store.Set("valid", 17, 30))
	v, ok := store.Take("valid")
	require.True(t, ok)
	require.Equal(t, 17, v)
	_, ok = store.Take("valid")
	require.False(t, ok)

	store.Store.Store("expired", itemWithTTL{Expires: time.Now().Unix() - 1, Value: 17})
	_, ok = store.Take("expired")
	require.False(t, ok)
}

func TestRedisTake(t *testing.T) {
	conn := redigomock.NewConn()
	pool := &redis.Pool{Dial: func() (redis.Conn, error) { return conn, nil }, MaxIdle: 1}
	defer pool.Close()
	store := &RedisStore{pool: pool}
	raw, err := serializer(17)
	require.NoError(t, err)
	conn.Command("EVALSHA", takeValue.Hash(), 1, "valid").Expect(raw)
	conn.Command("EVALSHA", takeValue.Hash(), 1, "missing").Expect(nil)
	v, ok := store.Take("valid")
	require.True(t, ok)
	require.Equal(t, 17, v)
	_, ok = store.Take("missing")
	require.False(t, ok)
}
