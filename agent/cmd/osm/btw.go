package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"osm/internal/model"
	"osm/internal/term"
)

// btwEntry: one side question and its answer, kept in memory for bare /btw reprints.
type btwEntry struct {
	question, answer string
	at               time.Time
}

// btw answers a side question against a read-only snapshot of the main conversation.
// One model request, no tools, no engine, no scope checks, and nothing goes back into
// c.msgs: the main thread never learns the question was asked. Bare /btw reprints
// the last answer.
func (c *chat) btw(arg string) {
	if arg == "" {
		if len(c.btws) == 0 {
			c.say(term.Dim, "usage: /btw <question>  (answer shows inline, main thread untouched)")
			return
		}
		last := c.btws[len(c.btws)-1]
		c.say(term.Dim, "btw: "+last.question)
		c.scr.Print(c.scr.Markdown(last.answer, c.o.Width())...)
		return
	}
	cl, _, _, _, err := c.client()
	if err != nil {
		c.say(term.Red, err.Error())
		return
	}
	snap := compact(c.msgs)
	if len(snap) > 24 {
		snap = snap[len(snap)-24:] // the tail is what the question is usually about
	}
	msgs := []model.Msg{
		{Role: "system", Content: fmt.Sprintf("You are osm answering a by-the-way question. The messages below are a read-only snapshot of the main conversation (tool output and thinking already dropped); nothing you say goes back into it. No tools: answer from the snapshot and general knowledge, directly, in a few lines. Working folder %s, mode %s, model %s.", c.dirName(), c.mode, c.modelName())},
	}
	msgs = append(msgs, snap...)
	msgs = append(msgs, model.Msg{Role: "user", Content: arg})
	c.say(term.Dim, "btw: "+arg)
	c.reply, c.printed, c.streamed = "", 0, false
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	var rep model.Reply
	go func() {
		defer close(done)
		rep, err = cl.Chat(ctx, msgs, nil, model.Params{Temperature: 0.7, TopP: 0.9, TopK: 20,
			MaxTokens: 4096, Effort: c.effort})
	}()
	c.mu.Lock()
	c.phase, c.step = "btw", 0
	c.mu.Unlock()
	c.wait(cancel, done)
	c.endReply() // a streamed answer's last partial line
	c.mu.Lock()
	c.phase = ""
	streamed := c.streamed
	c.mu.Unlock()
	switch {
	case ctx.Err() != nil:
		c.say(term.Dim, "btw stopped ("+c.stopKey+")")
		return
	case err != nil:
		c.say(term.Red, err.Error())
		return
	case strings.TrimSpace(rep.Msg.Content) == "":
		c.say(term.Red, "no answer: the model returned no text")
		return
	}
	if !streamed { // a server that ignored "stream": print the reply whole
		c.scr.Print(c.scr.Markdown(rep.Msg.Content, c.o.Width())...)
	}
	c.btws = append(c.btws, btwEntry{question: arg, answer: rep.Msg.Content, at: time.Now()})
	if len(c.btws) > 10 {
		c.btws = c.btws[len(c.btws)-10:]
	}
}
