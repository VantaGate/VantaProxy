// VantaProxy: All-in-Go encrypted HTTP/HTTPS proxy and demo HTTP server
// Usage:
// 1. Start demo HTTP server: go run secure_tunnel_proxy_server.go http --listen :8080
// 2. Start proxy server: go run secure_tunnel_proxy_server.go server --listen :9000 --password "yourpass"
// 3. Start proxy client: go run secure_tunnel_proxy_server.go client --remote "server_ip:9000" --password "yourpass" --http ":8081"
// Set your browser, curl, or wget to use localhost:8080 for HTTP/HTTPS

package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

const bufferSize = 32 * 1024

type Encryptor struct {
	aead cipher.AEAD
}

func NewEncryptor(password string) *Encryptor {
	key := sha256.Sum256([]byte(password))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		log.Fatalf("AES cipher error: %v", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		log.Fatalf("GCM error: %v", err)
	}
	return &Encryptor{aead: aead}
}

func (e *Encryptor) Encrypt(plain []byte) []byte {
	nonce := make([]byte, e.aead.NonceSize())
	binary.BigEndian.PutUint64(nonce, uint64(time.Now().UnixNano()))
	return e.aead.Seal(nonce, nonce, plain, nil)
}

func (e *Encryptor) Decrypt(ciphertext []byte) ([]byte, error) {
	nonceSize := e.aead.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce := ciphertext[:nonceSize]
	return e.aead.Open(nil, nonce, ciphertext[nonceSize:], nil)
}

func tunnel(local net.Conn, remote net.Conn, enc *Encryptor, encrypt bool) {
	defer local.Close()
	defer remote.Close()
	done := make(chan struct{})
	go func() {
		buf := make([]byte, bufferSize)
		for {
			n, err := local.Read(buf)
			if n > 0 {
				data := buf[:n]
				if encrypt {
					data = enc.Encrypt(data)
				}
				binary.Write(remote, binary.BigEndian, uint32(len(data)))
				remote.Write(data)
			}
			if err != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	go func() {
		for {
			var length uint32
			err := binary.Read(remote, binary.BigEndian, &length)
			if err != nil {
				break
			}
			data := make([]byte, length)
			_, err = io.ReadFull(remote, data)
			if err != nil {
				break
			}
			if !encrypt {
				data, err = enc.Decrypt(data)
				if err != nil {
					break
				}
			}
			local.Write(data)
		}
		done <- struct{}{}
	}()
	<-done
}

func runHTTPServer(listenAddr string) {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "Hello from Go HTTP server! Path: %s\n", r.URL.Path)
	})
	log.Printf("Go HTTP server listening on %s", listenAddr)
	log.Fatal(http.ListenAndServe(listenAddr, nil))
}

func runServer(listenAddr, password string) {
	enc := NewEncryptor(password)
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		log.Fatalf("Listen error: %v", err)
	}
	log.Printf("Proxy server listening on %s", listenAddr)
	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go handleServerConn(conn, enc)
	}
}

func handleServerConn(conn net.Conn, enc *Encryptor) {
	defer conn.Close()
	var headerLen uint32
	if err := binary.Read(conn, binary.BigEndian, &headerLen); err != nil {
		return
	}
	header := make([]byte, headerLen)
	if _, err := io.ReadFull(conn, header); err != nil {
		return
	}
	dest := string(header)
	upstream, err := net.Dial("tcp", dest)
	if err != nil {
		log.Printf("Failed to connect to %s: %v", dest, err)
		return
	}
	log.Printf("Proxying to %s", dest)
	tunnel(upstream, conn, enc, false)
}

func runClientHTTP(remoteAddr, password, localAddr string) {
	enc := NewEncryptor(password)
	ln, err := net.Listen("tcp", localAddr)
	if err != nil {
		log.Fatalf("Local listen error: %v", err)
	}
	log.Printf("HTTP Proxy listening on %s (forwarding via %s)", localAddr, remoteAddr)
	for {
		clientConn, err := ln.Accept()
		if err != nil {
			continue
		}
		go handleHTTPProxy(clientConn, remoteAddr, enc)
	}
}

func handleHTTPProxy(clientConn net.Conn, remoteAddr string, enc *Encryptor) {
	defer clientConn.Close()
	clientReader := bufio.NewReader(clientConn)
	firstLine, err := clientReader.ReadString('\n')
	if err != nil {
		return
	}
	line := strings.TrimSpace(firstLine)
	var targetAddr string
	if strings.HasPrefix(line, "CONNECT ") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return
		}
		targetAddr = fields[1]
		fmt.Fprintf(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	} else {
		headers := []string{line}
		// Read all headers
		for {
			h, err := clientReader.ReadString('\n')
			if err != nil || h == "\r\n" || h == "\n" {
				break
			}
			headers = append(headers, strings.TrimSpace(h))
		}
		host := ""
		for _, h := range headers {
			if strings.HasPrefix(strings.ToLower(h), "host:") {
				host = strings.TrimSpace(h[5:])
			}
		}
		// Parse host: if the port is missing, default to 80
		if host == "" {
			host = "localhost:80"
		} else if !strings.Contains(host, ":") {
			host = host + ":80"
		}
		targetAddr = host
		req := strings.Join(headers, "\r\n") + "\r\n\r\n"
		remoteConn, err := net.Dial("tcp", remoteAddr)
		if err != nil {
			return
		}
		defer remoteConn.Close()
		targetBytes := []byte(targetAddr)
		binary.Write(remoteConn, binary.BigEndian, uint32(len(targetBytes)))
		remoteConn.Write(targetBytes)
		tunnel(&preloadConn{Conn: clientConn, preload: []byte(req)}, remoteConn, enc, true)
		return
	}
	remoteConn, err := net.Dial("tcp", remoteAddr)
	if err != nil {
		return
	}
	defer remoteConn.Close()
	targetBytes := []byte(targetAddr)
	binary.Write(remoteConn, binary.BigEndian, uint32(len(targetBytes)))
	remoteConn.Write(targetBytes)
	tunnel(clientConn, remoteConn, enc, true)
}

type preloadConn struct {
	net.Conn
	preload []byte
}

func (p *preloadConn) Read(b []byte) (int, error) {
	if len(p.preload) > 0 {
		n := copy(b, p.preload)
		p.preload = p.preload[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage:")
		fmt.Println("  http --listen :8080                  # Start Go HTTP server")
		fmt.Println("  server --listen :9000 --password ... # Start encrypted tunnel server")
		fmt.Println("  client --remote server_ip:9000 --password ... --http :8081 # Start proxy client")
		return
	}

	mode := os.Args[1]
	fs := flag.NewFlagSet("tunnel", flag.ExitOnError)
	listen := fs.String("listen", ":9000", "Server listen address")
	remote := fs.String("remote", "", "Tunnel server address")
	password := fs.String("password", "", "Tunnel password")
	httpProxy := fs.String("http", "", "Local HTTP proxy address (client HTTP/HTTPS proxy mode)")
	fs.Parse(os.Args[2:])

	switch mode {
	case "http":

		runHTTPServer(*listen)
	case "server":
		if *listen == "" || *password == "" {
			fmt.Println("Server usage: server --listen :9000 --password yourpass")
			return
		}
		runServer(*listen, *password)
	case "client":
		if *remote == "" || *password == "" || *httpProxy == "" {
			fmt.Println("Client usage: client --remote server_ip:9000 --password yourpass --http :8081")
			return
		}
		runClientHTTP(*remote, *password, *httpProxy)
	default:
		fmt.Println("Unknown mode:", mode)
	}
}