// Command demoapi serves crossfire's deliberately vulnerable demo API on
// localhost and can write recorded sessions for its three users.
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"

	"github.com/denma98/crossfire/internal/demo"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:8088", "address (keep it on localhost: the API is vulnerable on purpose)")
	write := flag.String("write-hars", "", "record alice, bob and admin sessions into this directory, then keep serving")
	unsafe := flag.Bool("unsafe", false, "with -write-hars: include a state-changing PUT in the sessions")
	flag.Parse()

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	base := "http://" + ln.Addr().String()
	go func() { log.Fatal(http.Serve(ln, demo.New())) }()
	if *write != "" {
		files, err := demo.Traffic(base, *unsafe)
		if err != nil {
			log.Fatal(err)
		}
		os.MkdirAll(*write, 0o755)
		for name, f := range files {
			p := filepath.Join(*write, name+".har")
			if err := f.Save(p); err != nil {
				log.Fatal(err)
			}
			fmt.Println("wrote", p)
		}
	}
	fmt.Fprintf(os.Stderr, "demo API (deliberately vulnerable) on %s\n", base)
	select {}
}
