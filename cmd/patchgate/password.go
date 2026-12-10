package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

const (
	maxPasswordBytes = 72 // bcrypt ignores everything beyond 72 bytes
	utf8BOM          = "\xef\xbb\xbf"
)

// readPassword reads a password without echo from the terminal (asking
// twice) or as the first line of stdin when stdin is not a terminal.
func readPassword(prompt string, minLength int) (string, error) {
	var password string
	var err error
	if term.IsTerminal(int(os.Stdin.Fd())) {
		password, err = promptTwice(prompt)
	} else {
		password, err = readLine()
	}
	if err != nil {
		return "", err
	}
	if utf8.RuneCountInString(password) < minLength || len(password) > maxPasswordBytes {
		return "", fmt.Errorf("password must have at least %d characters and at most %d bytes", minLength, maxPasswordBytes)
	}
	return password, nil
}

func promptTwice(prompt string) (string, error) {
	first, err := promptOnce(prompt)
	if err != nil {
		return "", err
	}
	second, err := promptOnce("Repeat: ")
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("passwords do not match")
	}
	return first, nil
}

func promptOnce(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	secret, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}
	return string(secret), nil
}

// readLine returns the first line of stdin. A leading UTF-8 byte order mark,
// as added by Windows PowerShell when piping, is removed.
func readLine() (string, error) {
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("read password from stdin: %w", err)
	}
	return strings.TrimPrefix(strings.TrimRight(line, "\r\n"), utf8BOM), nil
}
