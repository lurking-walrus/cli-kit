package clikit

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Just enough of the D-Bus protocol to call the Secret Service. A secret goes
// only over the session bus's local socket, never to a helper program.

const (
	dbusCall   = 1
	dbusReturn = 2
	dbusError  = 3

	fieldPath        = 1
	fieldInterface   = 2
	fieldMember      = 3
	fieldErrorName   = 4
	fieldReplySerial = 5
	fieldDestination = 6
	fieldSignature   = 8

	dbusMaxMessage = 1 << 20
)

// dbusBuffer writes values in D-Bus's little-endian wire format. Alignment
// counts from the start of the buffer, which is right for a header and for a
// body, as both start on an 8-byte boundary.
type dbusBuffer struct{ b []byte }

func (d *dbusBuffer) align(n int) {
	for len(d.b)%n != 0 {
		d.b = append(d.b, 0)
	}
}

func (d *dbusBuffer) uint32(v uint32) {
	d.align(4)
	d.b = binary.LittleEndian.AppendUint32(d.b, v)
}

// str is a string or an object path.
func (d *dbusBuffer) str(s string) {
	d.uint32(uint32(len(s)))
	d.b = append(append(d.b, s...), 0)
}

func (d *dbusBuffer) signature(s string) {
	d.b = append(append(d.b, byte(len(s))), s...)
	d.b = append(d.b, 0)
}

// array writes an array whose elements are aligned to n bytes.
func (d *dbusBuffer) array(n int, elements func()) {
	d.uint32(0)
	at := len(d.b) - 4
	d.align(n)
	start := len(d.b)
	elements()
	binary.LittleEndian.PutUint32(d.b[at:], uint32(len(d.b)-start))
}

func (d *dbusBuffer) bytes(b []byte) { d.array(1, func() { d.b = append(d.b, b...) }) }

// dbusReader reads values by their signature. Arrays of bytes become []byte,
// other arrays, structs and dictionary entries []any, and a variant its value.
type dbusReader struct {
	b     []byte
	pos   int
	order binary.ByteOrder
	bad   bool
}

func (r *dbusReader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b)-r.pos {
		r.bad = true
		return nil
	}
	r.pos += n
	return r.b[r.pos-n : r.pos]
}

func (r *dbusReader) align(n int) { r.take((n - r.pos%n) % n) }

func (r *dbusReader) uint32() uint32 {
	r.align(4)
	if b := r.take(4); b != nil {
		return r.order.Uint32(b)
	}
	return 0
}

func (r *dbusReader) string(n int) string {
	s := r.take(n)
	r.take(1)
	return string(s)
}

func (r *dbusReader) signature() string {
	if b := r.take(1); b != nil {
		return r.string(int(b[0]))
	}
	return ""
}

func dbusAlignment(c byte) int {
	switch c {
	case 'y', 'g', 'v':
		return 1
	case 'n', 'q':
		return 2
	case 'x', 't', 'd', '(', '{':
		return 8
	}
	return 4
}

// dbusType returns the first complete type in sig and the rest.
func dbusType(sig string) (first, rest string) {
	if sig == "" {
		return "", ""
	}
	n := 1
	switch sig[0] {
	case 'a':
		t, _ := dbusType(sig[1:])
		n += len(t)
	case '(', '{':
		for depth := 1; depth > 0 && n < len(sig); n++ {
			switch sig[n] {
			case '(', '{':
				depth++
			case ')', '}':
				depth--
			}
		}
	}
	return sig[:n], sig[n:]
}

func (r *dbusReader) value(t string, depth int) any {
	if t == "" || depth > 16 {
		r.bad = true
		return nil
	}
	switch t[0] {
	case 'y':
		if b := r.take(1); b != nil {
			return b[0]
		}
	case 'b':
		return r.uint32() != 0
	case 'u', 'i', 'h':
		return r.uint32()
	case 'n', 'q':
		r.align(2)
		r.take(2)
	case 'x', 't', 'd':
		r.align(8)
		r.take(8)
	case 's', 'o':
		return r.string(int(r.uint32()))
	case 'g':
		return r.signature()
	case 'v':
		sig := r.signature()
		return r.value(sig, depth+1)
	case '(', '{':
		r.align(8)
		if len(t) < 2 {
			r.bad = true
			return nil
		}
		return r.values(t[1:len(t)-1], depth+1)
	case 'a':
		n := int(r.uint32())
		if len(t) < 2 {
			r.bad = true
			return nil
		}
		r.align(dbusAlignment(t[1]))
		if t == "ay" {
			return r.take(n)
		}
		if r.bad || n < 0 || n > len(r.b)-r.pos {
			r.bad = true
			return nil
		}
		out, end := []any{}, r.pos+n
		for r.pos < end && !r.bad {
			out = append(out, r.value(t[1:], depth+1))
		}
		return out
	default:
		r.bad = true
	}
	return nil
}

func (r *dbusReader) values(sig string, depth int) []any {
	var out []any
	for sig != "" && !r.bad {
		var t string
		t, sig = dbusType(sig)
		out = append(out, r.value(t, depth))
	}
	return out
}

type dbusMessage struct {
	typ     byte
	serial  uint32
	replyTo uint32
	path    string
	iface   string
	member  string
	errName string
	sig     string
	body    []any
}

var errDBusBroken = errors.New("the session bus sent something unreadable")

// marshalDBus writes a message. body must already be in wire format.
func marshalDBus(m dbusMessage, destination string, body []byte) []byte {
	d := &dbusBuffer{b: []byte{'l', m.typ, 0, 1}}
	d.uint32(uint32(len(body)))
	d.uint32(m.serial)
	d.array(8, func() {
		field := func(code byte, sig string, write func()) {
			d.align(8)
			d.b = append(d.b, code)
			d.signature(sig)
			write()
		}
		text := func(code byte, sig, v string) {
			if v != "" {
				field(code, sig, func() { d.str(v) })
			}
		}
		text(fieldPath, "o", m.path)
		text(fieldInterface, "s", m.iface)
		text(fieldMember, "s", m.member)
		text(fieldErrorName, "s", m.errName)
		text(fieldDestination, "s", destination)
		if m.replyTo != 0 {
			field(fieldReplySerial, "u", func() { d.uint32(m.replyTo) })
		}
		if m.sig != "" {
			field(fieldSignature, "g", func() { d.signature(m.sig) })
		}
	})
	d.align(8)
	return append(d.b, body...)
}

func readDBus(in io.Reader) (dbusMessage, error) {
	var m dbusMessage
	head := make([]byte, 16)
	if _, err := io.ReadFull(in, head); err != nil {
		return m, err
	}
	var order binary.ByteOrder = binary.LittleEndian
	if head[0] == 'B' {
		order = binary.BigEndian
	}
	bodyLen, fieldsLen := int(order.Uint32(head[4:])), int(order.Uint32(head[12:]))
	if bodyLen < 0 || fieldsLen < 0 || bodyLen > dbusMaxMessage || fieldsLen > dbusMaxMessage {
		return m, errDBusBroken
	}
	bodyAt := (16 + fieldsLen + 7) &^ 7
	all := make([]byte, bodyAt+bodyLen)
	copy(all, head)
	if _, err := io.ReadFull(in, all[16:]); err != nil {
		return m, err
	}
	m.typ, m.serial = head[1], order.Uint32(head[8:])
	h := &dbusReader{b: all[:16+fieldsLen], pos: 12, order: order}
	fields, _ := h.value("a(yv)", 0).([]any)
	for _, f := range fields {
		pair, _ := f.([]any)
		if len(pair) != 2 {
			return m, errDBusBroken
		}
		code, _ := pair[0].(byte)
		s, _ := pair[1].(string)
		n, _ := pair[1].(uint32)
		switch code {
		case fieldPath:
			m.path = s
		case fieldInterface:
			m.iface = s
		case fieldMember:
			m.member = s
		case fieldErrorName:
			m.errName = s
		case fieldReplySerial:
			m.replyTo = n
		case fieldSignature:
			m.sig = s
		}
	}
	b := &dbusReader{b: all[bodyAt:], order: order}
	m.body = b.values(m.sig, 0)
	if h.bad || b.bad {
		return m, errDBusBroken
	}
	return m, nil
}

// sessionBus is the session bus's address, or "". A cron job has no
// DBUS_SESSION_BUS_ADDRESS, so the usual socket is tried too.
func sessionBus(getenv func(string) string) string {
	if a := getenv("DBUS_SESSION_BUS_ADDRESS"); a != "" {
		return a
	}
	dirs := []string{getenv("XDG_RUNTIME_DIR"), "/run/user/" + strconv.Itoa(os.Getuid())}
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		if _, err := os.Stat(dir + "/bus"); err == nil {
			return "unix:path=" + dir + "/bus"
		}
	}
	return ""
}

// dialBus connects to the first unix socket in address.
func dialBus(address string, deadline time.Time) (net.Conn, error) {
	for _, one := range strings.Split(address, ";") {
		rest, ok := strings.CutPrefix(one, "unix:")
		if !ok {
			continue
		}
		for _, kv := range strings.Split(rest, ",") {
			k, v, _ := strings.Cut(kv, "=")
			v, err := url.PathUnescape(v)
			if err != nil || (k != "path" && k != "abstract") {
				continue
			}
			if k == "abstract" {
				v = "@" + v
			}
			return net.DialTimeout("unix", v, time.Until(deadline))
		}
	}
	return nil, errors.New("the session bus address is not a local socket")
}

type dbusConn struct {
	conn   net.Conn
	in     *bufio.Reader
	serial uint32
}

// openBus connects and says hello. Everything done on the connection has to
// finish within timeout.
func openBus(address string, timeout time.Duration) (*dbusConn, error) {
	deadline := time.Now().Add(timeout)
	conn, err := dialBus(address, deadline)
	if err != nil {
		return nil, err
	}
	c := &dbusConn{conn: conn, in: bufio.NewReader(conn)}
	err = conn.SetDeadline(deadline)
	if err == nil {
		uid := hex.EncodeToString([]byte(strconv.Itoa(os.Getuid())))
		_, err = io.WriteString(conn, "\x00AUTH EXTERNAL "+uid+"\r\n")
	}
	if err == nil {
		var line string
		if line, err = c.in.ReadString('\n'); err == nil && !strings.HasPrefix(line, "OK ") {
			err = errors.New("the session bus refused the connection")
		}
	}
	if err == nil {
		_, err = io.WriteString(conn, "BEGIN\r\n")
	}
	if err == nil {
		_, err = c.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", "", nil, "s")
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return c, nil
}

// dbusErrorReply is an error from the other end, by name only: its text could
// repeat what was sent.
type dbusErrorReply string

func (e dbusErrorReply) Error() string { return "the session bus answered " + string(e) }

// call sends a method call and waits for its reply, whose signature must be
// want.
func (c *dbusConn) call(destination, path, iface, member, sig string, body []byte, want string) ([]any, error) {
	c.serial++
	m := dbusMessage{typ: dbusCall, serial: c.serial, path: path, iface: iface, member: member, sig: sig}
	if _, err := c.conn.Write(marshalDBus(m, destination, body)); err != nil {
		return nil, fmt.Errorf("writing to the session bus: %w", err)
	}
	for {
		reply, err := readDBus(c.in)
		if err != nil {
			return nil, fmt.Errorf("reading from the session bus: %w", err)
		}
		if reply.replyTo != c.serial {
			continue // a signal
		}
		if reply.typ == dbusError {
			return nil, dbusErrorReply(reply.errName)
		}
		if reply.typ != dbusReturn || reply.sig != want {
			return nil, errDBusBroken
		}
		return reply.body, nil
	}
}
