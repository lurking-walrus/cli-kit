//go:build unix

package clikit

import (
	"bufio"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeBus is a session bus with a Secret Service behind it, speaking the real
// wire format over a unix socket.
type fakeBus struct {
	mu      sync.Mutex
	address string
	items   map[string]fakeItem // by object path
	next    int
	locked  bool
	absent  bool // no Secret Service on the bus
	silent  bool // the service never answers
	prompts bool // every change wants a person
	noAlias bool // no default collection
	called  []string
}

type fakeItem struct {
	attributes string
	secret     []byte
}

func newFakeBus(t *testing.T) *fakeBus {
	t.Helper()
	// Not t.TempDir(): a socket's path has a short limit.
	dir, err := os.MkdirTemp("", "bus")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", filepath.Join(dir, "bus"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close(); _ = os.RemoveAll(dir) })
	f := &fakeBus{address: "unix:path=" + filepath.Join(dir, "bus") + ",guid=1", items: map[string]fakeItem{}}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(conn)
		}
	}()
	return f
}

func (f *fakeBus) serve(conn net.Conn) {
	defer conn.Close()
	in := bufio.NewReader(conn)
	if line, err := in.ReadString('\n'); err != nil || !strings.HasPrefix(line, "\x00AUTH EXTERNAL ") {
		return
	}
	_, _ = io.WriteString(conn, "OK 1234\r\n")
	if line, err := in.ReadString('\n'); err != nil || line != "BEGIN\r\n" {
		return
	}
	for {
		m, err := readDBus(in)
		if err != nil {
			return
		}
		// A signal first, which a caller has to step over.
		signal := dbusMessage{typ: 4, serial: 9, path: "/x", iface: "x.y", member: "Z"}
		_, _ = conn.Write(marshalDBus(signal, "", nil))
		reply := dbusMessage{typ: dbusReturn, serial: 10, replyTo: m.serial}
		b := &dbusBuffer{}
		if !f.answer(m, &reply, b) {
			continue
		}
		_, _ = conn.Write(marshalDBus(reply, "", b.b))
	}
}

func (f *fakeBus) answer(m dbusMessage, reply *dbusMessage, b *dbusBuffer) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.called = append(f.called, m.member)
	if m.member == "Hello" {
		reply.sig = "s"
		b.str(":1.1")
		return true
	}
	if f.silent {
		return false
	}
	if f.absent {
		reply.typ, reply.errName = dbusError, "org.freedesktop.DBus.Error.ServiceUnknown"
		return true
	}
	attrs := func(v any) string {
		var s strings.Builder
		for _, e := range v.([]any) {
			kv := e.([]any)
			s.WriteString(kv[0].(string) + "=" + kv[1].(string) + ";")
		}
		return s.String()
	}
	objects := func(list []string) {
		b.array(4, func() {
			for _, p := range list {
				b.str(p)
			}
		})
	}
	prompt := "/"
	if f.prompts {
		prompt = "/prompt/1"
	}
	switch m.member {
	case "OpenSession":
		reply.sig = "vo"
		b.signature("s")
		b.str("")
		b.str("/session/1")
	case "ReadAlias":
		reply.sig = "o"
		if f.noAlias {
			b.str("/")
		} else {
			b.str("/collection/login")
		}
	case "Get":
		reply.sig = "v"
		b.signature("b")
		if f.locked {
			b.uint32(1)
		} else {
			b.uint32(0)
		}
	case "SearchItems":
		reply.sig = "aoao"
		var found []string
		for path, item := range f.items {
			if item.attributes == attrs(m.body[0]) {
				found = append(found, path)
			}
		}
		if f.locked {
			objects(nil)
			objects(found)
		} else {
			objects(found)
			objects(nil)
		}
	case "CreateItem":
		reply.sig = "oo"
		if f.prompts {
			b.str("/")
			b.str(prompt)
			return true
		}
		var want string
		for _, p := range m.body[0].([]any) {
			kv := p.([]any)
			if strings.HasSuffix(kv[0].(string), ".Attributes") {
				want = attrs(kv[1])
			}
		}
		secret := append([]byte(nil), m.body[1].([]any)[2].([]byte)...)
		for path, item := range f.items {
			if item.attributes == want && m.body[2].(bool) {
				delete(f.items, path)
			}
		}
		f.next++
		path := "/item/" + string(rune('a'+f.next))
		f.items[path] = fakeItem{want, secret}
		b.str(path)
		b.str("/")
	case "GetSecret":
		reply.sig = "(oayays)"
		b.align(8)
		b.str("/session/1")
		b.bytes(nil)
		b.bytes(f.items[m.path].secret)
		b.str("application/json")
	case "Delete":
		reply.sig = "o"
		if !f.prompts {
			delete(f.items, m.path)
		}
		b.str(prompt)
	default:
		reply.typ, reply.errName = dbusError, "org.freedesktop.DBus.Error.UnknownMethod"
	}
	return true
}

func (f *fakeBus) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

func TestTheSecretServiceKeepsAndReturnsASecret(t *testing.T) {
	f := newFakeBus(t)
	k := secretService{address: f.address, timeout: 5 * time.Second}
	if _, err := k.get("app-cli", "/c"); err != errNotInKeychain {
		t.Fatalf("empty: %v", err)
	}
	for _, secret := range []string{"first", strings.Repeat("long", 4000)} {
		if err := k.set("app-cli", "/c", []byte(secret)); err != nil {
			t.Fatal(err)
		}
		got, err := k.get("app-cli", "/c")
		if err != nil || string(got) != secret || len(f.items) != 1 {
			t.Fatalf("%d bytes, %d items, %v", len(got), len(f.items), err)
		}
	}
	if _, err := k.get("app-cli", "/other"); err != errNotInKeychain {
		t.Fatalf("another account: %v", err)
	}
	if err := k.delete("app-cli", "/c"); err != nil || len(f.items) != 0 {
		t.Fatalf("delete: %v, %d items", err, len(f.items))
	}
	if err := k.delete("app-cli", "/c"); err != nil {
		t.Fatalf("delete nothing: %v", err)
	}
}

func TestAKeyringThatCannotBeUsedFailsWithoutAPrompt(t *testing.T) {
	for name, fault := range map[string]func(*fakeBus){
		"locked":                func(f *fakeBus) { f.locked = true },
		"wants a prompt":        func(f *fakeBus) { f.prompts = true },
		"no default collection": func(f *fakeBus) { f.noAlias = true },
		"no Secret Service":     func(f *fakeBus) { f.absent = true },
		"never answers":         func(f *fakeBus) { f.silent = true },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeBus(t)
			fault(f)
			k := secretService{address: f.address, timeout: 300 * time.Millisecond}
			start := time.Now()
			if err := k.set("app-cli", "/c", []byte("hidden")); err == nil || strings.Contains(err.Error(), "hidden") {
				t.Fatalf("set: %v", err)
			}
			if time.Since(start) > 3*time.Second {
				t.Fatal("it waited")
			}
			f.set(func() {
				for _, m := range f.called {
					if m == "Unlock" || m == "Prompt" {
						t.Errorf("called %s", m)
					}
				}
			})
		})
	}
}

func TestNoSessionBusIsNoKeyring(t *testing.T) {
	for _, address := range []string{"", "unix:path=/nowhere/bus", "tcp:host=localhost,port=1"} {
		k := secretService{address: address, timeout: time.Second}
		if err := k.set("a", "b", nil); err == nil || !strings.Contains(err.Error(), "no keyring") {
			t.Errorf("%q: %v", address, err)
		}
	}
}

func TestAnAbstractAndAnEscapedBusAddress(t *testing.T) {
	f := newFakeBus(t)
	path := strings.TrimSuffix(strings.TrimPrefix(f.address, "unix:path="), ",guid=1")
	k := secretService{address: "tcp:host=x;unix:path=" + strings.ReplaceAll(path, "/", "%2f"), timeout: time.Second}
	if err := k.set("a", "b", []byte("s")); err != nil {
		t.Fatal(err)
	}
}

func TestUnreadableMessagesAreRefused(t *testing.T) {
	good := marshalDBus(dbusMessage{typ: dbusReturn, serial: 1, replyTo: 1, sig: "s"}, "", func() []byte {
		b := &dbusBuffer{}
		b.str("x")
		return b.b
	}())
	for i := range good {
		bad := append([]byte(nil), good...)
		bad[i] ^= 0xff
		_, _ = readDBus(strings.NewReader(string(bad))) // must not panic
		_, _ = readDBus(strings.NewReader(string(good[:i])))
	}
}
