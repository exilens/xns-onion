package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"

	"github.com/exilens/xns-onion/onion"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "xns-onion:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return errors.New("command is required")
	}

	switch args[0] {
	case "address":
		if len(args) != 2 {
			return errors.New("usage: xns-onion address OWNER_KEY")
		}
		public, err := hex.DecodeString(args[1])
		if err != nil {
			return fmt.Errorf("owner key: %w", err)
		}
		address, err := onion.Address(public)
		if err != nil {
			return err
		}
		fmt.Println(address)
		return nil

	case "owner":
		if len(args) != 2 {
			return errors.New("usage: xns-onion owner ONION_ADDRESS")
		}
		public, err := onion.PublicKey(args[1])
		if err != nil {
			return err
		}
		fmt.Println(hex.EncodeToString(public))
		return nil

	case "service":
		if len(args) != 3 {
			return errors.New("usage: xns-onion service PRIVATE_KEY.pem DIRECTORY")
		}
		service, err := onion.ServiceFromPEM(args[1])
		if err != nil {
			return err
		}
		if err := onion.WriteService(args[2], service); err != nil {
			return err
		}
		printService(service)
		return nil

	case "inspect":
		if len(args) != 2 {
			return errors.New("usage: xns-onion inspect DIRECTORY")
		}
		service, err := onion.ReadService(args[1])
		if err != nil {
			return err
		}
		printService(service)
		return nil

	case "help", "-h", "--help":
		usage()
		return nil

	default:
		usage()
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func printService(service onion.Service) {
	fmt.Printf("owner_key: %s\n", hex.EncodeToString(service.PublicKey))
	fmt.Printf("onion_address: %s\n", service.Address)
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  xns-onion address OWNER_KEY
  xns-onion owner ONION_ADDRESS
  xns-onion service PRIVATE_KEY.pem DIRECTORY
  xns-onion inspect DIRECTORY`)
}
