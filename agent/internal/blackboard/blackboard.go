// Package blackboard is the engagement state (state.json): the source of truth, not the chat log. It holds every
// tool execution with an id and output hash, the gate's verdicts (accepted and rejected), and blocked attempts.
// A run resumes from it, and its Summary replaces old chat history when the context is full.
package blackboard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"osm/internal/evidence"
)

type Exec struct {
	ID     string    `json:"id"`
	Tool   string    `json:"tool"`
	Input  string    `json:"input"`
	Out    string    `json:"out"`
	SHA256 string    `json:"sha256"` // of Out; the audit log carries the same hash
	Ran    bool      `json:"ran"`    // executed against the target, so it counts as evidence
	Time   time.Time `json:"time"`
}

// Task is one step of the model's task list (the tasks tool).
type Task struct {
	Text string `json:"text"`
	Done bool   `json:"done"`
}

type Failed struct {
	Input  string `json:"input"`
	Reason string `json:"reason"`
}

type State struct {
	Task     string             `json:"task"`
	Scope    string             `json:"scope"`
	Assets   []string           `json:"assets"` // the targets: challenge dir, URL
	Attempt  int                `json:"attempt"`
	Steps    int                `json:"steps"`
	Status   string             `json:"status"` // running | solved | unsolved | killed | error
	Execs    []Exec             `json:"execs"`
	Findings []evidence.Verdict `json:"findings"` // accepted and rejected, with reasons
	Failed   []Failed           `json:"failed"`   // blocked or refused calls, with reasons
	Tasks    []Task             `json:"tasks,omitempty"`
	path     string

	mu     sync.Mutex // helpers log to their parent's state from their own goroutines
	parent *State     // a helper's: the job's state
}

// Helper is a helper's own state: its task and what it did, for its context. All it logs goes to s too, where the
// ids come from, so the job's gate and its state.json hold everything.
func (s *State) Helper(task string) *State {
	return &State{Task: task, Scope: s.Scope, Assets: s.Assets, Attempt: 1, Status: "running", parent: s}
}

func New(path, task, scope string, assets []string) *State {
	return &State{Task: task, Scope: scope, Assets: assets, Attempt: 1, Status: "running", path: path}
}

// Path is where Save writes state.json.
func (s *State) Path() string { return s.path }

func Load(path string) (*State, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := &State{path: path}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// Save writes atomically (temp file + rename), so a kill mid-write never leaves a torn state.json.
func (s *State) Save() error {
	if s.parent != nil {
		return s.parent.Save()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *State) AddExec(tool, input, out string, ran bool) Exec {
	if s.parent != nil {
		e := s.parent.AddExec(tool, input, out, ran)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.Execs = append(s.Execs, e)
		return e
	}
	h := sha256.Sum256([]byte(out))
	s.mu.Lock()
	defer s.mu.Unlock()
	e := Exec{ID: fmt.Sprintf("e%d", len(s.Execs)+1), Tool: tool, Input: input, Out: out,
		SHA256: hex.EncodeToString(h[:]), Ran: ran, Time: time.Now().UTC()}
	s.Execs = append(s.Execs, e)
	return e
}

func (s *State) Block(input, reason string) {
	if s.parent != nil {
		s.parent.Block(input, reason)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Failed = append(s.Failed, Failed{input, reason})
}

func (s *State) Find(v evidence.Verdict) {
	if s.parent != nil {
		s.parent.Find(v)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Findings = append(s.Findings, v)
}

// Proven: the job, helpers included, already has this claim proven.
func (s *State) Proven(claim string) bool {
	if s.parent != nil {
		return s.parent.Proven(claim)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(s.Findings, func(f evidence.Verdict) bool { return f.OK && f.Claim == claim })
}

// AddTask: the user added to the job while it ran.
func (s *State) AddTask(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Task += "\n\nThe user added: " + text
}

func (s *State) Step() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Steps++
}

func (s *State) SetTasks(l []Task) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Tasks = l
}

// Log: a copy of the recorded calls, in order.
func (s *State) Log() []Exec {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.Execs)
}

// Obs: every recorded call, in order. Only those that ran against the target keep their output (evidence); the
// others keep just their input, so a flag the model typed into one (a file it wrote) is known as typed.
func (s *State) Obs() []evidence.Obs {
	s.mu.Lock()
	defer s.mu.Unlock()
	var o []evidence.Obs
	for _, e := range s.Execs {
		ob := evidence.Obs{ID: e.ID, Input: e.Input}
		if e.Ran {
			ob.Out = e.Out
		}
		o = append(o, ob)
	}
	return o
}

func short(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// TaskList: the task list, one "☐ text" or "☑ text" line per task; "" when there is none.
func (s *State) TaskList() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.taskList()
}

func (s *State) taskList() string {
	var l []string
	for _, t := range s.Tasks {
		l = append(l, map[bool]string{true: "☑ ", false: "☐ "}[t.Done]+t.Text)
	}
	return strings.Join(l, "\n")
}

// Summary renders the state for the model in at most max chars: latest executions first to survive,
// plus the last blocked calls and rejected answers. Terse: the model pays for every token.
func (s *State) Summary(max int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var tail []string
	for _, f := range s.Failed[len(s.Failed)-min(len(s.Failed), 3):] {
		tail = append(tail, fmt.Sprintf("blocked `%s`: %s", short(f.Input, 100), short(f.Reason, 100)))
	}
	n := 0
	for i := len(s.Findings) - 1; i >= 0 && n < 3; i-- {
		if v := s.Findings[i]; !v.OK {
			tail, n = append(tail, fmt.Sprintf("rejected answer %s: %s", v.Claim, v.Reason)), n+1
		}
	}
	if l := s.taskList(); l != "" {
		tail = append(tail, "tasks:\n"+l)
	}
	head := "[State so far, from the engine's log (outputs shortened):"
	used := len(head) + 1
	for _, t := range tail {
		used += len(t) + 1
	}
	var execs []string
	for i := len(s.Execs) - 1; i >= 0; i-- {
		e := s.Execs[i]
		l := fmt.Sprintf("#%s %s `%s` -> %s", e.ID, e.Tool, short(e.Input, 120), short(e.Out, 160))
		if used+len(l)+1 > max {
			break
		}
		execs, used = append([]string{l}, execs...), used+len(l)+1
	}
	return strings.Join(append(append([]string{head}, execs...), tail...), "\n") + "]"
}
