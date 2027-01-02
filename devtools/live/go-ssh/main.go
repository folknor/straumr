// Manual foreign peer only. The runner passes a private socket pair on stdin,
// a disposable host key and a fresh directory. Never listen on a network.
package main

import (
	"errors"
	"fmt"
	"golang.org/x/crypto/ssh"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "version" {
		info, ok := debug.ReadBuildInfo()
		if ok {
			for _, dep := range info.Deps {
				if dep.Path == "golang.org/x/crypto" && dep.Replace == nil {
					fmt.Println("sftp-env", info.GoVersion, dep.Path, dep.Version)
					return
				}
			}
		}
		log.Fatal("missing Go SSH version")
	}
	if err := serve(); err != nil {
		log.Fatal(err)
	}
}

func serve() error {
	sftp := os.Getenv("STRAUMR_LIVE_SFTP_SERVER")
	if !filepath.IsAbs(sftp) {
		return errors.New("expected absolute STRAUMR_LIVE_SFTP_SERVER from the live runner")
	}
	conn, err := net.FileConn(os.Stdin)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, ok := conn.(*net.UnixConn); !ok {
		return errors.New("expected socket pair")
	}
	config := &ssh.ServerConfig{}
	switch os.Args[1] {
	case "ssh.go.aes128-gcm":
		config.Ciphers = []string{"aes128-gcm@openssh.com"}
		config.PasswordCallback = func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if c.User() != "fixture" || string(p) != "fixture" {
				return nil, errors.New("bad fixture login")
			}
			return nil, nil
		}
	case "ssh.go.aes256-gcm":
		config.Ciphers = []string{"aes256-gcm@openssh.com"}
		config.NoClientAuth = true
	default:
		return errors.New("unknown profile")
	}
	key, err := os.ReadFile("host")
	if err != nil {
		return err
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return err
	}
	config.AddHostKey(signer)
	server, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return err
	}
	defer server.Close()
	go ssh.DiscardRequests(requests)
	open := <-channels
	if server.User() != "fixture" || open == nil || open.ChannelType() != "session" {
		return errors.New("expected fixture session")
	}
	ch, reqs, err := open.Accept()
	if err != nil {
		return err
	}
	req := <-reqs
	var subsystem struct{ Name string }
	if req == nil || req.Type != "subsystem" || ssh.Unmarshal(req.Payload, &subsystem) != nil || subsystem.Name != "sftp" {
		return errors.New("expected sftp")
	}
	if err := req.Reply(true, nil); err != nil {
		return err
	}
	go ssh.DiscardRequests(reqs)
	cmd := exec.Command(sftp)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = ch, ch, os.Stderr
	if err := cmd.Run(); err != nil {
		return err
	}
	if err := ch.CloseWrite(); err != nil {
		return err
	}
	if _, err := ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0})); err != nil {
		return err
	}
	if err := ch.Close(); err != nil {
		return err
	}
	// Wait for the client's close before dropping the socket.
	for extra := range channels {
		extra.Reject(ssh.Prohibited, "single session")
	}
	return nil
}
