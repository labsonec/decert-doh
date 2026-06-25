package main

import (
	"fmt"
	"github.com/miekg/dns"
	"os"
)

func load(f string) *dns.Msg { b, _ := os.ReadFile(f); m := new(dns.Msg); m.Unpack(b); return m }
func main() {
	a := load("our.bin")
	c := load("cf.bin")
	fmt.Printf("ours: RD=%v RA=%v AA=%v TC=%v rcode=%d ans=%d\n", a.RecursionDesired, a.RecursionAvailable, a.Authoritative, a.Truncated, a.Rcode, len(a.Answer))
	fmt.Printf("cf:   RD=%v RA=%v AA=%v TC=%v rcode=%d ans=%d\n", c.RecursionDesired, c.RecursionAvailable, c.Authoritative, c.Truncated, c.Rcode, len(c.Answer))
}
