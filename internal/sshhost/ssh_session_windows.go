//go:build windows

package sshhost

import (
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
	"unsafe"

	"github.com/MelonSmasher/noli-mesh-core/internal/winsec"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows"
)

// A session on Windows is one process tree in a job object, running with the
// helper's own (never elevated) token and an environment built from the user's
// registry, not from the helper's. A terminal is a pseudo console; without one,
// stdin, stdout and stderr are three separate pipes.

// PROC_THREAD_ATTRIBUTE_JOB_LIST puts a process in a job as it is created, so
// no descendant can start outside it.
const procThreadAttributeJobList = 0x2000D

// privilegedProcess: an elevated token, or one that can't be read, never runs
// sessions, as root never does on Unix.
func privilegedProcess() bool {
	elevated, err := winsec.Elevated()
	return err != nil || elevated
}

// sessionToken is this process's token with the access CreateEnvironmentBlock
// needs, which the pseudo handle lacks.
func sessionToken() (windows.Token, error) {
	var token windows.Token
	err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &token)
	return token, err
}

func sshHome() (string, error) {
	token, err := sessionToken()
	if err != nil {
		return "", err
	}
	defer token.Close()
	return token.GetUserProfileDirectory()
}

func sftpStream(channel ssh.Channel) io.ReadWriteCloser { return newSFTPDrivePaths(channel) }

// sshEnvironment is what the user gets at sign-in, from the machine's and their
// own registry settings, plus the names the client may set. Nothing of the
// helper's own environment reaches a session.
func sshEnvironment(token windows.Token, requested map[string]string) ([]string, error) {
	base, err := token.Environ(false)
	if err != nil {
		return nil, err
	}
	result := make([]string, 0, len(base)+len(requested))
	for _, entry := range base {
		// Windows compares names without case, and hidden ones start with "=".
		name, _, _ := strings.Cut(entry, "=")
		overridden := false
		for key := range requested {
			overridden = overridden || strings.EqualFold(name, key)
		}
		if !overridden {
			result = append(result, entry)
		}
	}
	for name, value := range requested {
		result = append(result, name+"="+value)
	}
	// CreateProcess documents a block sorted by name without regard to case.
	slices.SortStableFunc(result, func(a, b string) int {
		return strings.Compare(environmentName(a), environmentName(b))
	})
	return result, nil
}

func environmentName(entry string) string {
	name, _, _ := strings.Cut(strings.TrimPrefix(entry, "="), "=")
	if strings.HasPrefix(entry, "=") {
		name = "=" + name
	}
	return strings.ToUpper(name)
}

// environmentBlock is entries as CreateProcess takes them: NUL-terminated
// UTF-16 strings and a final NUL.
func environmentBlock(entries []string) ([]uint16, error) {
	var block []uint16
	for _, entry := range entries {
		wide, err := windows.UTF16FromString(entry)
		if err != nil {
			return nil, err
		}
		block = append(block, wide...)
	}
	if len(block) == 0 {
		block = append(block, 0)
	}
	return append(block, 0), nil
}

type sshProcess struct {
	process windows.Handle
	job     windows.Handle
	input   *os.File
	outputs []*os.File
	done    chan error

	mu       sync.Mutex
	console  windows.Handle // 0 without a terminal, and once it is closing
	signaled string         // the signal request that ended the session
	exited   bool           // the first process ended; its handles are closed
}

func startSSHProcess(channel ssh.Channel, command string, shellRequest bool, terminal *sshPTYRequest, env map[string]string) (*sshProcess, error) {
	// Windows takes UTF-16: other bytes would silently run a different command.
	if !utf8.ValidString(command) {
		return nil, errors.New("command is not UTF-8")
	}
	token, err := sessionToken()
	if err != nil {
		return nil, err
	}
	defer token.Close()
	entries, err := sshEnvironment(token, env)
	if err != nil {
		return nil, err
	}
	environment, err := environmentBlock(entries)
	if err != nil {
		return nil, err
	}
	home, err := token.GetUserProfileDirectory()
	if err != nil {
		return nil, err
	}
	shell, err := configuredShell()
	if err != nil {
		return nil, err
	}
	line := shell.interactive()
	if !shellRequest {
		line = shell.execute(command)
	}

	process := &sshProcess{done: make(chan error, 1)}
	// Whatever isn't handed over by the end is closed.
	var closers []func()
	defer func() {
		for _, closer := range closers {
			closer()
		}
	}()
	job, err := newSessionJob()
	if err != nil {
		return nil, err
	}
	started := false
	defer func() {
		if !started {
			windows.CloseHandle(job)
			if process.input != nil {
				process.input.Close()
			}
			for _, output := range process.outputs {
				output.Close()
			}
			if process.console != 0 {
				windows.ClosePseudoConsole(process.console)
			}
		}
	}()
	pipe := func(childReads bool) (*os.File, windows.Handle, error) {
		ours, child, err := sshPipe(childReads)
		if err == nil {
			closers = append(closers, func() { windows.CloseHandle(child) })
		}
		return ours, child, err
	}

	attributes, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		return nil, err
	}
	defer attributes.Delete()
	if err := attributes.Update(procThreadAttributeJobList, unsafe.Pointer(&job), unsafe.Sizeof(job)); err != nil {
		return nil, err
	}
	startup := &windows.StartupInfoEx{ProcThreadAttributeList: attributes.List()}
	startup.Cb = uint32(unsafe.Sizeof(*startup))
	// Set in both cases: under a pseudo console the empty handles stop the
	// child from taking over the helper's own redirected ones.
	startup.Flags = windows.STARTF_USESTDHANDLES
	flags := uint32(windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_UNICODE_ENVIRONMENT)

	var stdin, stdout, stderr windows.Handle
	if process.input, stdin, err = pipe(true); err != nil {
		return nil, err
	}
	addOutput := func(handle *windows.Handle) error {
		ours, child, err := pipe(false)
		if err == nil {
			process.outputs, *handle = append(process.outputs, ours), child
		}
		return err
	}
	if err := addOutput(&stdout); err != nil {
		return nil, err
	}
	if terminal != nil {
		allowTerminalInterrupt()
		size := consoleSize(sshWindow{terminal.Columns, terminal.Rows, terminal.Width, terminal.Height})
		if err := windows.CreatePseudoConsole(size, stdin, stdout, 0, &process.console); err != nil {
			return nil, err
		}
		// The attribute's value is the handle itself, not a pointer to it.
		if err := attributes.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, *(*unsafe.Pointer)(unsafe.Pointer(&process.console)), unsafe.Sizeof(process.console)); err != nil {
			return nil, err
		}
	} else {
		if err := addOutput(&stderr); err != nil {
			return nil, err
		}
		inherited := []windows.Handle{stdin, stdout, stderr}
		for _, handle := range inherited {
			if err := windows.SetHandleInformation(handle, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
				return nil, err
			}
		}
		// Only these three, whatever else is inheritable in this process.
		if err := attributes.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&inherited[0]), uintptr(len(inherited))*unsafe.Sizeof(inherited[0])); err != nil {
			return nil, err
		}
		startup.StdInput, startup.StdOutput, startup.StdErr = stdin, stdout, stderr
		flags |= windows.CREATE_NO_WINDOW
	}

	application, err := windows.UTF16PtrFromString(shell.path)
	if err != nil {
		return nil, err
	}
	commandLine, err := windows.UTF16PtrFromString(line)
	if err != nil {
		return nil, err
	}
	directory, err := windows.UTF16PtrFromString(home)
	if err != nil {
		return nil, err
	}
	var info windows.ProcessInformation
	if err := windows.CreateProcess(application, commandLine, nil, nil, terminal == nil, flags, &environment[0], directory, &startup.StartupInfo, &info); err != nil {
		return nil, err
	}
	started = true
	windows.CloseHandle(info.Thread)
	process.process, process.job = info.Process, job

	var output sync.WaitGroup
	writers := []io.Writer{channel, channel.Stderr()}
	for index, reader := range process.outputs {
		output.Add(1)
		go func() { defer output.Done(); io.Copy(writers[index], reader) }()
	}
	go func() {
		io.Copy(process.input, channel)
		// Closing a pseudo console's input would end the session, and Windows has
		// no end-of-file character to send in its place.
		if terminal == nil {
			process.input.Close()
		}
	}()
	go process.wait(channel, &output)
	return process, nil
}

// wait observes the first process's exit, ends the rest of the session, and
// reports once its output is delivered.
func (p *sshProcess) wait(channel ssh.Channel, output *sync.WaitGroup) {
	windows.WaitForSingleObject(p.process, windows.INFINITE)
	var code uint32
	err := windows.GetExitCodeProcess(p.process, &code)
	p.mu.Lock()
	windows.TerminateJobObject(p.job, 1)
	windows.CloseHandle(p.job)
	windows.CloseHandle(p.process)
	p.exited = true
	console, signaled := p.console, p.signaled
	p.console = 0
	p.mu.Unlock()
	if console != 0 {
		// Writes out what the terminal still holds and then ends its output. It
		// can wait for that output to be read, so never on this goroutine.
		go windows.ClosePseudoConsole(console)
	}
	drained := make(chan struct{})
	go func() { output.Wait(); close(drained) }()
	select {
	case <-drained:
	case <-time.After(2 * time.Second):
		p.closeOutputs()
		select {
		case <-drained:
		case <-time.After(time.Second):
			channel.Close() // Also interrupt SSH output-window backpressure.
			<-drained
		}
	}
	p.closeOutputs()
	p.input.Close()
	if err == nil && (code != 0 || signaled != "") {
		err = &sshExitError{code: code, signal: signaled}
	}
	p.done <- err
}

func (p *sshProcess) closeOutputs() {
	for _, output := range p.outputs {
		output.Close()
	}
}

func (p *sshProcess) stop() {
	p.terminate("")
	p.input.Close()
	p.closeOutputs()
}

// terminate ends every process of the session.
func (p *sshProcess) terminate(signal string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.exited {
		return os.ErrProcessDone
	}
	if p.signaled == "" {
		p.signaled = signal
	}
	return windows.TerminateJobObject(p.job, 1)
}

// signalNamed ends the session for the signals that mean that. Windows can
// deliver no other, INT included: with a terminal the client sends Ctrl+C as
// input, and without one there's no console to share with the process.
func (p *sshProcess) signalNamed(name string) error {
	switch name {
	case "HUP", "KILL", "QUIT", "TERM":
		return p.terminate(name)
	default:
		return errors.ErrUnsupported
	}
}

func (p *sshProcess) resize(window sshWindow) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.console == 0 {
		return os.ErrClosed
	}
	if window.Columns == 0 || window.Rows == 0 {
		return nil // Unknown: keep the size it has.
	}
	return windows.ResizePseudoConsole(p.console, consoleSize(window))
}

type sshExitError struct {
	code   uint32
	signal string
}

func (e *sshExitError) Error() string { return "session process failed" }

func sshExit(channel ssh.Channel, err error) {
	status := uint32(0)
	if err != nil {
		status = 1
		var exit *sshExitError
		if errors.As(err, &exit) {
			if exit.signal != "" {
				channel.SendRequest("exit-signal", false, ssh.Marshal(struct {
					Signal            string
					CoreDumped        bool
					Message, Language string
				}{exit.signal, false, "", ""}))
				return
			}
			status = exit.code
		}
	}
	channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
}

// newSessionJob is a job whose processes all end when it is terminated or its
// only handle closes, a helper crash included. It allows no breakaway.
func newSessionJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

// The pseudo console arrived in Windows 10 1809 and Server 2019; the helper
// runs on 1607 and 2016 too, where terminals are refused and commands work.
var procCreatePseudoConsole = windows.NewLazySystemDLL("kernel32.dll").NewProc("CreatePseudoConsole")

func sshTerminalAvailable() bool { return procCreatePseudoConsole.Find() == nil }

// Console sizes are signed 16-bit.
const maxConsoleSize = 1<<15 - 1

func sshWindowAllowed(window sshWindow) bool {
	return window.Columns <= maxConsoleSize && window.Rows <= maxConsoleSize && window.Width <= 65535 && window.Height <= 65535
}

// consoleSize: a client with no terminal of its own sends 0x0, which a pseudo
// console refuses.
func consoleSize(window sshWindow) windows.Coord {
	if window.Columns == 0 || window.Rows == 0 {
		return windows.Coord{X: 80, Y: 24}
	}
	return windows.Coord{X: int16(window.Columns), Y: int16(window.Rows)}
}

var procSetConsoleCtrlHandler = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetConsoleCtrlHandler")

// allowTerminalInterrupt undoes an ignored Ctrl+C this process may have started
// with (from CREATE_NEW_PROCESS_GROUP): children inherit it, and Ctrl+C would
// do nothing in a session's terminal.
var allowTerminalInterrupt = sync.OnceFunc(func() {
	if procSetConsoleCtrlHandler.Find() == nil {
		syscall.SyscallN(procSetConsoleCtrlHandler.Addr(), 0, 0)
	}
})
