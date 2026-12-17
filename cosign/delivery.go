// Package cosign makes a push token's signature together over one
// connection (a Yggdrasil TCP stream between the relay and Say): the relay
// proposes the token, Say checks it is an APNs or Google token it may sign
// (short-lived, of the key's team or account) and adds its part. Google's
// RSA signature the relay ends; APNs' ECDSA one Say ends and sends to the
// relay, which checks it (RelayAPNs: the party that ends a Lindell17
// signing must not be one anyone can play). Neither ever sees the other's
// part.
package cosign

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"

	"github.com/bronlabs/bron-crypto/pkg/mpc/sharing"
)

// maxFrame bounds one frame (Lindell17's messages with 3072-bit Paillier
// and their proofs are tens of KB).
const maxFrame = 4 << 20

// The frames' kinds: the parties' own messages (requests, answers), and a
// signing protocol's, tagged with the signing's number.
const (
	kindControl byte = 0
	kindMPC     byte = 1
)

// mailbox is a signing's buffer of frames; maxEarly the signings whose
// frames may wait for their mailbox.
const (
	mailbox  = 64
	maxEarly = 8
)

// ErrClosed: the connection is gone.
var ErrClosed = errors.New("cosign: connection closed")

// Conn is a connection between the relay and Say, read by one reader of
// its own that sorts what comes: the parties' messages in order, each
// signing's to that signing alone (a signing done leaves nothing that
// could take the next one's). Writes may come from any goroutine.
type Conn struct {
	c       net.Conn
	wmu     sync.Mutex
	mu      sync.Mutex
	control chan []byte
	signs   map[uint32]chan []byte
	early   map[uint32][][]byte // frames of a signing whose mailbox is not open yet
	next    uint32
	done    chan struct{}
	err     error
}

// NewConn starts reading c.
func NewConn(c net.Conn) *Conn {
	x := &Conn{c: c, control: make(chan []byte, 16), signs: map[uint32]chan []byte{}, early: map[uint32][][]byte{}, done: make(chan struct{})}
	go x.read()
	return x
}

// Close closes the connection.
func (x *Conn) Close() error { return x.c.Close() }

// RemoteAddr is the other party's address (on Yggdrasil: its key's).
func (x *Conn) RemoteAddr() net.Addr { return x.c.RemoteAddr() }

func (x *Conn) read() {
	defer close(x.done)
	for {
		var h [9]byte // kind, signing, length
		if _, err := io.ReadFull(x.c, h[:]); err != nil {
			x.fail(err)
			return
		}
		size := binary.BigEndian.Uint32(h[5:])
		if size > maxFrame {
			x.fail(errors.New("cosign: frame too large"))
			return
		}
		b := make([]byte, size)
		if _, err := io.ReadFull(x.c, b); err != nil {
			x.fail(err)
			return
		}
		switch h[0] {
		case kindControl:
			select {
			case x.control <- b:
			case <-x.done:
			}
		case kindMPC:
			id := binary.BigEndian.Uint32(h[1:])
			x.mu.Lock()
			ch := x.signs[id]
			if ch == nil {
				// Its request is still being read (the relay starts at
				// once): kept a little, for when the mailbox opens.
				if len(x.early) < maxEarly && len(x.early[id]) < mailbox {
					x.early[id] = append(x.early[id], b)
				}
			}
			x.mu.Unlock()
			if ch != nil {
				select {
				case ch <- b:
				default: // a signing that does not read: its messages go
				}
			}
		}
	}
}

func (x *Conn) fail(err error) {
	x.mu.Lock()
	x.err = err
	x.mu.Unlock()
}

func (x *Conn) write(kind byte, id uint32, b []byte) error {
	if len(b) > maxFrame {
		return errors.New("cosign: frame too large")
	}
	var h [9]byte
	h[0] = kind
	binary.BigEndian.PutUint32(h[1:], id)
	binary.BigEndian.PutUint32(h[5:], uint32(len(b)))
	x.wmu.Lock()
	defer x.wmu.Unlock()
	if _, err := x.c.Write(h[:]); err != nil {
		return err
	}
	_, err := x.c.Write(b)
	return err
}

// WriteControl sends a message of the parties' own.
func (x *Conn) WriteControl(b []byte) error { return x.write(kindControl, 0, b) }

// ReadControl is the next message of the parties' own.
func (x *Conn) ReadControl(ctx context.Context) ([]byte, error) {
	select {
	case b := <-x.control:
		return b, nil
	case <-x.done:
		select {
		case b := <-x.control:
			return b, nil
		default:
		}
		x.mu.Lock()
		err := x.err
		x.mu.Unlock()
		if err == nil || errors.Is(err, io.EOF) {
			err = ErrClosed
		}
		return nil, err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// newSigning opens signing id's mailbox (the relay picks id, Say takes it
// from the request); release closes it.
func (x *Conn) newSigning(id uint32) (in chan []byte, release func()) {
	in = make(chan []byte, mailbox)
	x.mu.Lock()
	for _, b := range x.early[id] {
		in <- b
	}
	delete(x.early, id)
	x.signs[id] = in
	x.mu.Unlock()
	return in, func() {
		x.mu.Lock()
		delete(x.signs, id)
		x.mu.Unlock()
	}
}

// nextID is the relay's number for its next signing.
func (x *Conn) nextID() uint32 {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.next++
	return x.next
}

// delivery is bron-crypto's network.Delivery for one signing between
// exactly two parties: every frame goes to, and comes from, the other.
type delivery struct {
	x       *Conn
	id      uint32
	in      chan []byte
	me, him sharing.ID
}

func (d *delivery) PartyID() sharing.ID  { return d.me }
func (d *delivery) Quorum() []sharing.ID { return []sharing.ID{min(d.me, d.him), max(d.me, d.him)} }

func (d *delivery) Send(ctx context.Context, to sharing.ID, msg []byte) error {
	if to != d.him {
		return errors.New("cosign: a message to a third party")
	}
	return d.x.write(kindMPC, d.id, msg)
}

func (d *delivery) Receive(ctx context.Context) (sharing.ID, []byte, error) {
	select {
	case b := <-d.in:
		return d.him, b, nil
	case <-d.x.done:
		return 0, nil, ErrClosed
	case <-ctx.Done():
		return 0, nil, ctx.Err()
	}
}
