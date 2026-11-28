package sshhost

import "golang.org/x/sys/unix"

const sshGetTermios = unix.TCGETS
const sshSetTermios = unix.TCSETS
