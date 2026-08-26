package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/crypto/curve25519"
	wgconn "golang.zx2c4.com/wireguard/conn"
	wgdevice "golang.zx2c4.com/wireguard/device"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "gen":
		if len(os.Args) != 3 {
			usage()
		}
		if err := generate(os.Args[2]); err != nil {
			panic(err)
		}
	case "serve":
		if len(os.Args) != 6 {
			usage()
		}
		port, err := strconv.Atoi(os.Args[5])
		if err != nil || port < 1 || port > 65535 {
			panic("invalid port")
		}
		if err := serve(os.Args[2], os.Args[3], os.Args[4], port); err != nil {
			panic(err)
		}
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: wgfixture gen DIR | wgfixture serve SERVER_PRIVATE_FILE CLIENT_PUBLIC_FILE NAME PORT")
	os.Exit(2)
}

func generate(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	pairs := []string{"client", "server1", "server2"}
	for _, name := range pairs {
		priv, pub, err := keyPair()
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name+".key"), []byte(base64.StdEncoding.EncodeToString(priv[:])+"\n"), 0o600); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name+".pub"), []byte(base64.StdEncoding.EncodeToString(pub[:])+"\n"), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func keyPair() ([32]byte, [32]byte, error) {
	var priv, pub [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return priv, pub, err
	}
	pubBytes, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return priv, pub, err
	}
	copy(pub[:], pubBytes)
	return priv, pub, nil
}

func readKey(path string) ([32]byte, error) {
	var out [32]byte
	data, err := os.ReadFile(path)
	if err != nil {
		return out, err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return out, err
	}
	if len(raw) != 32 {
		return out, fmt.Errorf("%s: expected 32-byte key, got %d", path, len(raw))
	}
	copy(out[:], raw)
	return out, nil
}

func serve(serverPrivateFile, clientPublicFile, name string, port int) error {
	serverPrivate, err := readKey(serverPrivateFile)
	if err != nil {
		return err
	}
	clientPublic, err := readKey(clientPublicFile)
	if err != nil {
		return err
	}

	tun := newDummyTUN(name)
	bind := wgconn.NewStdNetBind()
	dev := wgdevice.NewDevice(tun, bind, wgdevice.NewLogger(wgdevice.LogLevelSilent, ""))
	defer dev.Close()
	config := strings.Join([]string{
		"private_key=" + hex.EncodeToString(serverPrivate[:]),
		fmt.Sprintf("listen_port=%d", port),
		"public_key=" + hex.EncodeToString(clientPublic[:]),
		"",
	}, "\n")
	if err := dev.IpcSet(config); err != nil {
		return err
	}
	if err := dev.Up(); err != nil {
		return err
	}

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	<-ch
	return nil
}

type dummyTUN struct {
	name   string
	once   sync.Once
	closed chan struct{}
	events chan wgtun.Event
}

func newDummyTUN(name string) *dummyTUN {
	return &dummyTUN{name: name, closed: make(chan struct{}), events: make(chan wgtun.Event)}
}
func (t *dummyTUN) File() *os.File { return nil }
func (t *dummyTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	<-t.closed
	return 0, os.ErrClosed
}
func (t *dummyTUN) Write(bufs [][]byte, offset int) (int, error) { return len(bufs), nil }
func (t *dummyTUN) MTU() (int, error)                            { return 1420, nil }
func (t *dummyTUN) Name() (string, error)                        { return t.name, nil }
func (t *dummyTUN) Events() <-chan wgtun.Event                   { return t.events }
func (t *dummyTUN) BatchSize() int                               { return 1 }
func (t *dummyTUN) Close() error                                 { t.once.Do(func() { close(t.closed); close(t.events) }); return nil }

var _ wgtun.Device = (*dummyTUN)(nil)
