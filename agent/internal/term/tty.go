package term

import (
	"io"
	"sync"
	"syscall"
	"unsafe"
)

// Keyboard reads the terminal's input, and can be lent to another program (the user's editor). While that one has
// the terminal, osm must not sit in a read of it: the two would each get some of the keys. So Read waits for input
// without taking it, and a byte on the pipe takes it out of that wait.
type Keyboard struct {
	fd   int
	wake [2]int
	lent sync.Mutex // held while lent
}

func NewKeyboard(fd int) (*Keyboard, error) {
	k := &Keyboard{fd: fd}
	return k, syscall.Pipe2(k.wake[:], syscall.O_CLOEXEC)
}

func (k *Keyboard) Read(p []byte) (int, error) {
	for {
		var r syscall.FdSet
		for _, fd := range []int{k.fd, k.wake[0]} {
			r.Bits[fd/64] |= 1 << (fd % 64)
		}
		if _, err := syscall.Select(max(k.fd, k.wake[0])+1, &r, nil, nil, nil); err == syscall.EINTR {
			continue
		} else if err != nil {
			return 0, err
		}
		if r.Bits[k.wake[0]/64]&(1<<(k.wake[0]%64)) != 0 { // lent: what is typed now is not osm's
			syscall.Read(k.wake[0], make([]byte, 1))
			k.lent.Lock()
			k.lent.Unlock()
			continue
		}
		switch n, err := syscall.Read(k.fd, p); {
		case err == syscall.EINTR:
		case err != nil:
			return 0, err
		case n == 0:
			return 0, io.EOF
		default:
			return n, nil
		}
	}
}

// Lend keeps Read from taking input until back is called.
func (k *Keyboard) Lend() (back func()) {
	k.lent.Lock()
	syscall.Write(k.wake[1], []byte{0})
	return k.lent.Unlock
}

func ioctl(fd int, req uintptr, arg unsafe.Pointer) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(arg)); e != 0 {
		return e
	}
	return nil
}

func IsTerminal(fd int) bool {
	var t syscall.Termios
	return ioctl(fd, syscall.TCGETS, unsafe.Pointer(&t)) == nil
}

// MakeRaw puts the terminal in raw input mode (keys arrive one by one, unechoed; Ctrl-C is a key, not a signal)
// and keeps output processing, so "\n" still starts a new line. restore brings the old mode back.
func MakeRaw(fd int) (restore func(), err error) {
	var old syscall.Termios
	if err := ioctl(fd, syscall.TCGETS, unsafe.Pointer(&old)); err != nil {
		return nil, err
	}
	t := old
	t.Iflag &^= syscall.BRKINT | syscall.ICRNL | syscall.INLCR | syscall.IGNCR | syscall.ISTRIP | syscall.IXON | syscall.PARMRK
	t.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	t.Cflag |= syscall.CS8
	t.Cc[syscall.VMIN], t.Cc[syscall.VTIME] = 1, 0
	if err := ioctl(fd, syscall.TCSETS, unsafe.Pointer(&t)); err != nil {
		return nil, err
	}
	return func() { ioctl(fd, syscall.TCSETS, unsafe.Pointer(&old)) }, nil
}

// Height of the terminal in rows, 24 if unknown.
func Height(fd int) int {
	var ws struct{ Row, Col, X, Y uint16 }
	if ioctl(fd, syscall.TIOCGWINSZ, unsafe.Pointer(&ws)) != nil || ws.Row == 0 {
		return 24
	}
	return int(ws.Row)
}

// Width of the terminal in columns, 80 if unknown.
func Width(fd int) int {
	var ws struct{ Row, Col, X, Y uint16 }
	if ioctl(fd, syscall.TIOCGWINSZ, unsafe.Pointer(&ws)) != nil || ws.Col == 0 {
		return 80
	}
	return int(ws.Col)
}
