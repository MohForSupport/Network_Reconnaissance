package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
)

func CIDRToIPs(cidr string, limit int) ([]string, error) {
	var ips []string

	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, err
	}

	addr := prefix.Addr()

	for prefix.Contains(addr) {
		ips = append(ips, addr.String())
		if limit > 0 && len(ips) >= limit {
			break
		}
		addr = addr.Next()
	}

	return ips, nil
}

// this function read the cidrs from list.txt
func readCIDRsFRomStdin() ([]string, error) {
	var cidrs []string

	// Create a scanner to read from Stdin (keyboard or piped file)
	scanner := bufio.NewScanner(os.Stdin)

	for scanner.Scan() {
		line := scanner.Text()
		if line != "" {
			cidrs = append(cidrs, line)
		}
	}

	// Check if there was an error during scanning
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return cidrs, nil
}

func main() {
	limit := flag.Int("limit", 0, "Maximum number of IPs to output across all CIDR blocks. Use 0 for no limit.")
	flag.Parse()

	var cidrs []string
	var err error

	cidrs, err = readCIDRsFRomStdin()
	if err != nil {
		log.Fatalf("Error reading CIDRs from stdin: %v", err)
	}

	if len(cidrs) == 0 {
		log.Fatalf("No CIDR blocks provided")
	}

	printed := 0
	for _, cidr := range cidrs {
		remaining := 0
		if *limit > 0 {
			remaining = *limit - printed
			if remaining <= 0 {
				break
			}
		}

		ips, err := CIDRToIPs(cidr, remaining)
		if err != nil {
			log.Printf("Error processing CIDR %s: %v", cidr, err)
			continue
		}

		for _, ip := range ips {
			fmt.Println(ip)
			printed++
		}
	}
}
