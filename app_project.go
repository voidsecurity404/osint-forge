package main

import (
	"errors"
	"fmt"
	"log"
	"net/http"

	"osint-forge/internal/project"
)

// QueueStatus is what GET /api/queue reports.
type QueueStatus struct {
	Running bool     `json:"running"`
	Target  string   `json:"target"`
	Project string   `json:"project,omitempty"`
	Pending []string `json:"pending"`
}

// Enqueue runs the requests one after another (only one scan runs at a time).
// The first starts right away when nothing is running.
func (a *App) Enqueue(reqs []ScanRequest) error {
	if len(reqs) == 0 {
		return errors.New("нечего сканировать")
	}
	a.mu.Lock()
	a.queue = append(a.queue, reqs...)
	busy := a.running
	a.mu.Unlock()
	if !busy {
		a.startNext()
	}
	a.publish(evtQueue, a.Queue())
	return nil
}

// startNext starts the next queued scan, skipping requests that cannot start
// (invalid target). When another scan grabbed the slot first (the monitor),
// the request stays queued and starts after that one.
func (a *App) startNext() {
	for {
		a.mu.Lock()
		if a.running || len(a.queue) == 0 {
			a.mu.Unlock()
			return
		}
		req := a.queue[0]
		a.queue = a.queue[1:]
		a.mu.Unlock()

		err := a.startScan(req)
		if err == nil {
			a.publish(evtQueue, a.Queue())
			return
		}
		a.mu.Lock()
		busy := a.running
		if busy {
			a.queue = append([]ScanRequest{req}, a.queue...)
		}
		a.mu.Unlock()
		if busy {
			return
		}
		log.Printf("очередь: %s пропущена: %v", req.Target, err)
	}
}

// Queue reports the running scan and the pending ones.
func (a *App) Queue() QueueStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := QueueStatus{Running: a.running, Target: a.target, Project: a.curProject, Pending: []string{}}
	for _, r := range a.queue {
		st.Pending = append(st.Pending, r.Target)
	}
	return st
}

// clearQueue drops every pending scan (Stop means stop everything).
func (a *App) clearQueue() {
	a.mu.Lock()
	a.queue = nil
	a.mu.Unlock()
	a.publish(evtQueue, a.Queue())
}

// ScanProject queues every target of a project with the project's scope.
func (a *App) ScanProject(id string, consent bool) (int, error) {
	if a.projects == nil {
		return 0, errors.New("хранилище проектов недоступно")
	}
	p, ok := a.projects.Get(id)
	if !ok {
		return 0, errors.New("проект не найден")
	}
	reqs := make([]ScanRequest, 0, len(p.Targets))
	for _, t := range p.Targets {
		reqs = append(reqs, ScanRequest{Target: t, Consent: consent, ExtraScope: p.Scope, Project: p.Name})
	}
	return len(reqs), a.Enqueue(reqs)
}

// registerProjectRoutes wires /api/projects, /api/scope/parse and /api/queue.
func (a *App) registerProjectRoutes(mux *http.ServeMux) {
	store := func(w http.ResponseWriter) *project.Store {
		if a.projects == nil {
			writeErr(w, http.StatusServiceUnavailable, errors.New("хранилище проектов недоступно"))
		}
		return a.projects
	}
	mux.HandleFunc("GET /api/projects", func(w http.ResponseWriter, r *http.Request) {
		if s := store(w); s != nil {
			writeJSON(w, s.List())
		}
	})
	save := func(w http.ResponseWriter, r *http.Request, id string) {
		s := store(w)
		if s == nil {
			return
		}
		var p project.Project
		if !readJSON(w, r, &p) {
			return
		}
		p.ID = id
		out, err := s.Save(p)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, out)
	}
	mux.HandleFunc("POST /api/projects", func(w http.ResponseWriter, r *http.Request) { save(w, r, "") })
	mux.HandleFunc("PUT /api/projects/{id}", func(w http.ResponseWriter, r *http.Request) { save(w, r, r.PathValue("id")) })
	mux.HandleFunc("DELETE /api/projects/{id}", func(w http.ResponseWriter, r *http.Request) {
		if s := store(w); s != nil {
			if err := s.Delete(r.PathValue("id")); err != nil {
				writeErr(w, http.StatusInternalServerError, err)
				return
			}
			writeJSON(w, map[string]bool{"ok": true})
		}
	})
	mux.HandleFunc("POST /api/projects/{id}/scan", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Consent bool `json:"consent"`
		}
		if !readJSON(w, r, &body) {
			return
		}
		n, err := a.ScanProject(r.PathValue("id"), body.Consent)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "queued": n, "message": fmt.Sprintf("в очереди целей: %d", n)})
	})
	mux.HandleFunc("POST /api/scope/parse", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Text string `json:"text"`
		}
		if !readJSON(w, r, &body) {
			return
		}
		writeJSON(w, project.ParseScope(body.Text))
	})
	mux.HandleFunc("GET /api/queue", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, a.Queue())
	})
}
