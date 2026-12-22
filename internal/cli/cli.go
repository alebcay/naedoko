// Package cli implements the command-line interface of bootc-qcow2-builder.
//
// The command converts bootc container images to bootable QCOW2 disk
// images. It parses the OSTree object store (bare-split-xattrs mode)
// directly from the image layers and writes a GPT + ext4 filesystem
// into a qcow2 container. It runs fully unprivileged and offline on
// Linux and macOS.
package cli

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/bootc-qcow2-builder/internal/cleanup"
	"github.com/bootc-qcow2-builder/internal/pipeline"
	"github.com/bootc-qcow2-builder/internal/seed"
)

// Version is the semantic version of the tool.
const Version = "0.3.0"

const defaultBootableDiskGiB = 10

type cliOptions struct {
	verbose     bool
	help        bool
	version     bool
	diskSizeGiB int64
	filesystem  string
	seedPath    string
	seedNode    string
	positional  []string
}

// parseArgs parses the command line. All flags are boolean (except
// --disk-size=N) and may appear anywhere on the command line; everything
// after "--" is a positional argument. Everything else is a positional
// argument.
func parseArgs(args []string) (cliOptions, error) {
	var o cliOptions
	afterDoubleDash := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if afterDoubleDash {
			o.positional = append(o.positional, arg)
			continue
		}
		switch {
		case arg == "--":
			afterDoubleDash = true
		case arg == "-h" || arg == "--help":
			o.help = true
		case arg == "-v" || arg == "--verbose":
			o.verbose = true
		case arg == "--ver" || arg == "--version":
			o.version = true
		case strings.HasPrefix(arg, "--disk-size="):
			n, err := parseDiskSize(strings.TrimPrefix(arg, "--disk-size="))
			if err != nil {
				return o, err
			}
			o.diskSizeGiB = n
		case strings.HasPrefix(arg, "--filesystem="):
			fs := strings.TrimPrefix(arg, "--filesystem=")
			switch fs {
			case "ext4", "xfs", "btrfs":
				o.filesystem = fs
			default:
				return o, fmt.Errorf("unknown filesystem %q (want ext4, xfs or btrfs)", fs)
			}
		// --seed and --node accept both forms: --seed=path and
		// --seed path. The value of the space form must exist and must
		// not look like an option.
		case arg == "--seed" || strings.HasPrefix(arg, "--seed="):
			v, err := flagValue(args, &i, arg, "--seed", "a path to a seed manifest")
			if err != nil {
				return o, err
			}
			o.seedPath = v
		case arg == "--node" || strings.HasPrefix(arg, "--node="):
			v, err := flagValue(args, &i, arg, "--node", "a machine name from the manifest")
			if err != nil {
				return o, err
			}
			o.seedNode = v
		case strings.HasPrefix(arg, "-") && arg != "-":
			return o, fmt.Errorf("unknown option: %s", arg)
		default:
			o.positional = append(o.positional, arg)
		}
	}
	if o.seedNode != "" && o.seedPath == "" {
		return o, fmt.Errorf("--node needs --seed; name the manifest file")
	}
	return o, nil
}

// valueOf reads the value of a space-form option: the argument after
// index i. It fails when no value follows or the value looks like an
// option.
func valueOf(args []string, i *int, name string) (string, error) {
	if *i+1 >= len(args) || strings.HasPrefix(args[*i+1], "-") {
		return "", fmt.Errorf("%s needs a value, for example %s=<value>", name, name)
	}
	*i++
	return args[*i], nil
}

// flagValue reads the value of --name and --name=value. The empty-value
// error names what the option needs.
func flagValue(args []string, i *int, arg, name, what string) (string, error) {
	if arg == name {
		return valueOf(args, i, name)
	}
	v := strings.TrimPrefix(arg, name+"=")
	if v == "" {
		return "", fmt.Errorf("%s needs %s", name, what)
	}
	return v, nil
}

// parseDiskSize parses a size argument like "10" or "10GiB" into GiB. The
// minimum is 2: pipeline.RunOfflineBootableFS refuses smaller disks (no room
// for ESP + root), so the usage error fires at parse time instead of failing
// the build later.
func parseDiskSize(s string) (int64, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimSuffix(s, "gib")
	s = strings.TrimSuffix(s, "g")
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid disk size %q (want a number of GiB, e.g. 10)", s)
	}
	if n < 2 || n > 4096 {
		return 0, fmt.Errorf("disk size %d GiB out of range (2..4096)", n)
	}
	return n, nil
}

// Run executes the command line and returns the process exit code.
func Run(prog string, args []string, stdout, stderr io.Writer) int {
	// Signal cleanup: a SIGINT/SIGTERM kill skips every defer, so the
	// staging directories register with internal/cleanup and are
	// drained here before the process exits.
	cleanup.InstallSignalHandlers(os.Exit)

	opts, err := parseArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n\n", err)
		printUsage(stderr, prog)
		return 2
	}

	if opts.help {
		printUsage(stdout, prog)
		return 0
	}
	if opts.version {
		fmt.Fprintf(stdout, "bootc-qcow2-builder %s\n", Version)
		return 0
	}
	if opts.diskSizeGiB == 0 {
		opts.diskSizeGiB = defaultBootableDiskGiB
	}
	if opts.filesystem == "" {
		opts.filesystem = "ext4"
	}
	if len(opts.positional) != 2 {
		fmt.Fprintf(stderr, "Error: expected exactly 2 arguments, got %d\n\n", len(opts.positional))
		printUsage(stderr, prog)
		return 2
	}

	imageRef := opts.positional[0]
	outputPath := opts.positional[1]

	// Seeding: load the manifest and select the machine before any build
	// work starts, so a bad manifest is a usage error. A manifest with
	// one machine needs no --node.
	var seedSpec *pipeline.SeedSpec
	if opts.seedPath != "" {
		manifest, err := seed.Load(opts.seedPath)
		if err != nil {
			fmt.Fprintf(stderr, "Error: %v\n\n", err)
			printUsage(stderr, prog)
			return 2
		}
		machine, err := manifest.Select(opts.seedNode)
		if err != nil {
			fmt.Fprintf(stderr, "Error: %v\n\n", err)
			printUsage(stderr, prog)
			return 2
		}
		seedSpec = &pipeline.SeedSpec{Machine: machine}
		fmt.Fprintf(stderr, "seeding machine %s from %s\n", machine.Name, opts.seedPath)
	}

	// The tool has a single mode: offline bootable image construction.
	// There are no mode flags; the command line is just image + output.
	if err := pipeline.RunOfflineBootableFS(imageRef, outputPath, opts.diskSizeGiB, opts.filesystem, seedSpec, opts.verbose, stderr); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	return 0
}
