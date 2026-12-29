// Copyright (c) 2025 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"strconv"
	"strings"
)

// flags parses --name value, --name=value and booleans interspersed with positional arguments.
type flags struct {
	command string
	strings map[string]*string
	bools   map[string]*bool
	ints    map[string]*int
	order   []string

	// given records every flag that appeared on the command line, so a
	// caller can tell a flag given an empty value from one not given.
	given map[string]bool
}

func newFlags(command string) *flags {
	return &flags{
		command: command,
		strings: make(map[string]*string),
		bools:   make(map[string]*bool),
		ints:    make(map[string]*int),
		given:   make(map[string]bool),
	}
}

// Given reports whether name appeared on the command line.
func (f *flags) Given(name string) bool {
	return f.given[name]
}

// String declares a string flag with a default value and returns a pointer
// parse fills in.
func (f *flags) String(name, def string) *string {
	v := def
	f.strings[name] = &v
	f.order = append(f.order, name)
	return &v
}

// Int declares an integer flag with a default value.
func (f *flags) Int(name string, def int) *int {
	v := def
	f.ints[name] = &v
	f.order = append(f.order, name)
	return &v
}

// Bool declares a boolean flag, false unless given.
func (f *flags) Bool(name string) *bool {
	v := false
	f.bools[name] = &v
	f.order = append(f.order, name)
	return &v
}

// declaredFlag is one flag a command declares: its name, its kind (string,
// int or bool) and, for a string or int, its default value.
type declaredFlag struct {
	name string
	kind string
	def  string
}

// declared lists the flags of f in declaration order.
func (f *flags) declared() []declaredFlag {
	out := make([]declaredFlag, 0, len(f.order))
	for _, name := range f.order {
		d := declaredFlag{name: name}
		switch {
		case f.strings[name] != nil:
			d.kind, d.def = "string", *f.strings[name]
		case f.ints[name] != nil:
			d.kind, d.def = "int", strconv.Itoa(*f.ints[name])
		case f.bools[name] != nil:
			d.kind = "bool"
		}
		out = append(out, d)
	}
	return out
}

// parse consumes the declared flags out of args, wherever they appear, and
// returns the remaining positional arguments in order.
func (f *flags) parse(args []string) ([]string, error) {
	if sys.flagCapture != nil {
		sys.flagCapture(f.declared())
		return nil, errFlagsCaptured
	}

	var positional []string

	for i := 0; i < len(args); i++ {
		arg := args[i]

		// A bare "-" is a positional argument, not a flag: it is how a key
		// file names standard input.
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positional = append(positional, arg)
			continue
		}

		typed, inline, hasInline := strings.Cut(arg, "=")
		name := strings.TrimLeft(typed, "-")

		if f.bools[name] != nil || f.strings[name] != nil || f.ints[name] != nil {
			f.given[name] = true
		}

		switch {
		case f.bools[name] != nil:
			if hasInline {
				value, err := strconv.ParseBool(inline)
				if err != nil {
					return nil, &UsageError{Command: f.command, Detail: fmt.Sprintf("%s takes no value", typed)}
				}
				*f.bools[name] = value
				continue
			}
			*f.bools[name] = true

		case f.strings[name] != nil, f.ints[name] != nil:
			value := inline
			if !hasInline {
				if i+1 >= len(args) {
					return nil, &UsageError{Command: f.command, Detail: fmt.Sprintf("%s requires a value", typed)}
				}
				i++
				value = args[i]
			}
			if p := f.strings[name]; p != nil {
				*p = value
				continue
			}
			n, err := strconv.Atoi(value)
			if err != nil {
				return nil, &UsageError{Command: f.command, Detail: fmt.Sprintf("%s requires a number, not %q", typed, value)}
			}
			*f.ints[name] = n

		default:
			return nil, &UsageError{Command: f.command, Detail: fmt.Sprintf("unknown option %s", arg)}
		}
	}

	return positional, nil
}

// batchFlags declares --batch-mode, cryptsetup's spelling of "skip the
// confirmation prompt", and --yes, this tool's own alias for it, and returns
// a function reporting whether either is set.
func batchFlags(f *flags) func() bool {
	batch := f.Bool("batch-mode")
	yes := f.Bool("yes")
	return func() bool { return *batch || *yes }
}

// refuseOption returns a usage error that names arg if arg is an option given
// in place of an operand, for a command that does no option parsing. A bare
// "-" is an operand, as in parse.
func refuseOption(command, arg string) error {
	if strings.HasPrefix(arg, "-") && arg != "-" {
		return &UsageError{Command: command, Detail: fmt.Sprintf("unknown option %s", arg)}
	}
	return nil
}

// deviceArg returns the absolute path of the device given as the first operand
// of a command that does no option parsing; any later operand, such as a token
// id, is the caller's to read. An option in place of the device is a usage
// error, not a path; a device whose name starts with a dash is given as
// ./-name.
func deviceArg(command string, args []string) (string, error) {
	if len(args) < 1 {
		return "", &UsageError{Command: command, Detail: "want <device>"}
	}
	if err := refuseOption(command, args[0]); err != nil {
		return "", err
	}
	return absPath(command, args[0])
}
