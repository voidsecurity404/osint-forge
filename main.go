package main

import (
	"context"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"osint-forge/internal/config"
)

// version is set at build time: -ldflags "-X main.version=v1.2.3".
var version = "dev"

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	addr := flag.String("addr", "127.0.0.1:8081", "адрес для прослушивания (0.0.0.0:8081 откроет доступ из сети — авторизации нет!)")
	open := flag.Bool("open", false, "открыть интерфейс в браузере при запуске")
	token := flag.String("token", os.Getenv("OSINT_FORGE_TOKEN"), "токен доступа (env OSINT_FORGE_TOKEN); при прослушивании не на loopback создаётся автоматически")
	allowHost := flag.String("allow-host", "", "доп. допустимые имена в заголовке Host через запятую (например, recon.lan)")
	showVersion := flag.Bool("version", false, "показать версию и выйти")
	flag.Parse()
	if *showVersion {
		fmt.Println("osint-forge", version)
		return
	}

	opts := accessOpts{Token: strings.TrimSpace(*token), AllowHosts: map[string]bool{}}
	for _, h := range strings.Split(*allowHost, ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			opts.AllowHosts[h] = true
		}
	}
	if !isLoopbackAddr(*addr) {
		// Reachable from the network: a token is mandatory, and the Host check
		// is relaxed because clients use whatever name/IP reaches this machine.
		if opts.Token == "" {
			opts.Token = newToken()
		}
		opts.AnyHost = true
	}

	app := NewApp()
	defer app.shutdown()

	app.monitor = NewMonitor(app)
	if dir, err := config.Dir(); err == nil {
		if err := app.monitor.Persist(filepath.Join(dir, "monitor.json")); err != nil {
			log.Printf("не удалось загрузить наблюдения мониторинга: %v", err)
		}
	}
	app.OnScanDone(app.monitor.onScanDone)
	app.monitor.Start()

	dist, err := fs.Sub(assets, "frontend/dist")
	if err != nil {
		log.Fatal(err)
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           newRouter(app, dist, opts),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("listen %s: %v", *addr, err)
	}
	url := "http://" + displayAddr(*addr)
	if opts.Token != "" {
		url += "/?token=" + opts.Token
		fmt.Println("🔐 Доступ защищён токеном — откройте ссылку ниже (токен запомнится в cookie).")
	}
	fmt.Printf("🚀 Веб-интерфейс osint-forge: %s\n", url)
	if *open {
		openBrowser(url)
	}

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	fmt.Println("\n⏹  остановка…")
	app.CancelScan()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

func displayAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "localhost"
	}
	return net.JoinHostPort(host, port)
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}
