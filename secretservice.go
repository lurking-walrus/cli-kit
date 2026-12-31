package clikit

import (
	"errors"
	"fmt"
	"time"
)

// The freedesktop.org Secret Service, which GNOME Keyring and KWallet provide.
// An item goes in the default collection, with the attributes "service" and
// "account". Prompt is never called, so nobody is ever asked to unlock or
// create anything: a locked collection is one that can't be used.

const (
	secretsName       = "org.freedesktop.secrets"
	secretsPath       = "/org/freedesktop/secrets"
	secretsService    = "org.freedesktop.Secret.Service"
	secretsCollection = "org.freedesktop.Secret.Collection"
	secretsItem       = "org.freedesktop.Secret.Item"

	// secretServiceTimeout bounds one operation, so a service that is stuck
	// can't hold a command up for long.
	secretServiceTimeout = 10 * time.Second
)

var errKeyringLocked = errors.New("it is locked")

type secretService struct {
	address string
	timeout time.Duration
}

func (secretService) label() string  { return "the system keyring" }
func (secretService) remedy() string { return "Unlock your keyring in a desktop session" }

type secretSession struct {
	*dbusConn
	session string
}

func (s secretService) open() (*secretSession, error) {
	if s.address == "" {
		return nil, fmt.Errorf("%w: there is no D-Bus session", errNoKeyring)
	}
	bus, err := openBus(s.address, s.timeout)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errNoKeyring, err)
	}
	// "plain": the secret is not encrypted again on its way over the local
	// socket, which only this user and the bus can read.
	b := &dbusBuffer{}
	b.str("plain")
	b.signature("s")
	b.str("")
	out, err := bus.call(secretsName, secretsPath, secretsService, "OpenSession", "sv", b.b, "vo")
	if err != nil {
		_ = bus.conn.Close()
		var reply dbusErrorReply
		if errors.As(err, &reply) {
			err = fmt.Errorf("%w: no Secret Service answers (%s)", errNoKeyring, string(reply))
		}
		return nil, err
	}
	session, _ := out[1].(string)
	return &secretSession{bus, session}, nil
}

func (s *secretSession) service(member, sig string, body []byte, want string) ([]any, error) {
	return s.call(secretsName, secretsPath, secretsService, member, sig, body, want)
}

func attributes(d *dbusBuffer, service, account string) {
	d.array(8, func() {
		for _, kv := range [][2]string{{"service", service}, {"account", account}} {
			d.align(8)
			d.str(kv[0])
			d.str(kv[1])
		}
	})
}

func objectPaths(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, p := range list {
		s, _ := p.(string)
		out = append(out, s)
	}
	return out
}

func (s *secretSession) search(service, account string) (unlocked, locked []string, err error) {
	b := &dbusBuffer{}
	attributes(b, service, account)
	out, err := s.service("SearchItems", "a{ss}", b.b, "aoao")
	if err != nil {
		return nil, nil, err
	}
	return objectPaths(out[0]), objectPaths(out[1]), nil
}

// defaultCollection returns "" when there is none.
func (s *secretSession) defaultCollection() (path string, locked bool, err error) {
	b := &dbusBuffer{}
	b.str("default")
	out, err := s.service("ReadAlias", "s", b.b, "o")
	if err != nil {
		return "", false, err
	}
	if path, _ = out[0].(string); path == "/" || path == "" {
		return "", false, nil
	}
	b = &dbusBuffer{}
	b.str(secretsCollection)
	b.str("Locked")
	out, err = s.call(secretsName, path, "org.freedesktop.DBus.Properties", "Get", "ss", b.b, "v")
	if err != nil {
		return "", false, err
	}
	locked, _ = out[0].(bool)
	return path, locked, nil
}

func (k secretService) get(service, account string) ([]byte, error) {
	s, err := k.open()
	if err != nil {
		return nil, err
	}
	defer s.conn.Close()
	unlocked, locked, err := s.search(service, account)
	if err != nil {
		return nil, err
	}
	if len(unlocked) == 0 {
		if len(locked) > 0 {
			return nil, errKeyringLocked
		}
		// Some services can't search a locked collection.
		if _, isLocked, err := s.defaultCollection(); err != nil {
			return nil, err
		} else if isLocked {
			return nil, errKeyringLocked
		}
		return nil, errNotInKeychain
	}
	b := &dbusBuffer{}
	b.str(s.session)
	out, err := s.call(secretsName, unlocked[0], secretsItem, "GetSecret", "o", b.b, "(oayays)")
	if err != nil {
		return nil, err
	}
	secret, _ := out[0].([]any)
	if len(secret) != 4 {
		return nil, errDBusBroken
	}
	value, _ := secret[2].([]byte)
	return value, nil
}

func (k secretService) set(service, account string, secret []byte) error {
	s, err := k.open()
	if err != nil {
		return err
	}
	defer s.conn.Close()
	collection, locked, err := s.defaultCollection()
	switch {
	case err != nil:
		return err
	case collection == "":
		return errors.New("it has no default collection")
	case locked:
		return errKeyringLocked
	}
	b := &dbusBuffer{}
	b.array(8, func() { // the item's properties, a{sv}
		b.align(8)
		b.str(secretsItem + ".Label")
		b.signature("s")
		b.str(service + " sign-in")
		b.align(8)
		b.str(secretsItem + ".Attributes")
		b.signature("a{ss}")
		attributes(b, service, account)
	})
	b.align(8) // the Secret struct
	b.str(s.session)
	b.bytes(nil) // no parameters for "plain"
	b.bytes(secret)
	b.str("application/json")
	b.uint32(1) // replace the item with these attributes
	out, err := s.call(secretsName, collection, secretsCollection, "CreateItem", "a{sv}(oayays)b", b.b, "oo")
	if err != nil {
		return err
	}
	if item, _ := out[0].(string); item == "/" {
		return errKeyringLocked // it wants a person to answer a prompt
	}
	return nil
}

func (k secretService) delete(service, account string) error {
	s, err := k.open()
	if err != nil {
		return err
	}
	defer s.conn.Close()
	unlocked, locked, err := s.search(service, account)
	if err != nil {
		return err
	}
	if len(locked) > 0 {
		return errKeyringLocked
	}
	if len(unlocked) == 0 {
		if _, isLocked, err := s.defaultCollection(); err != nil {
			return err
		} else if isLocked {
			return errKeyringLocked
		}
	}
	for _, item := range unlocked {
		out, err := s.call(secretsName, item, secretsItem, "Delete", "", nil, "o")
		if err != nil {
			return err
		}
		if prompt, _ := out[0].(string); prompt != "/" {
			return errKeyringLocked
		}
	}
	return nil
}
