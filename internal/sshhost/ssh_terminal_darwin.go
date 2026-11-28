package sshhost

import "golang.org/x/sys/unix"

const sshGetTermios = unix.TIOCGETA
const sshSetTermios = unix.TIOCSETA
