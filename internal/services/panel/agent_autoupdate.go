package panel

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

type agentUpdateAttempt struct {
	target  string
	count   int
	retryAt time.Time // zero after acceptance or exhausted retries
}

// Registration runs on the read pump, which must stay free to receive results.
func (a *App) afterAgentRegister(ac *agentConn, event protocol.RegisterEvt) {
	go a.resumeLogStream(ac.serverID)
	go a.syncRegisteredAgent(ac, event)
}

func (a *App) syncRegisteredAgent(ac *agentConn, event protocol.RegisterEvt) {
	ctx := a.orch.ctx
	// Bound config delay even when a fleet reconnects and download slots are busy.
	queueConfig := sync.OnceFunc(func() {
		if ctx.Err() == nil && a.hub.isCurrentConnection(ac.serverID, ac) {
			a.orch.PushConfigIfManaged(ac.serverID)
		}
	})
	fallback := time.AfterFunc(30*time.Second, queueConfig)
	defer fallback.Stop()
	for {
		restarting, retryAt := a.tryAgentUpgrade(ctx, ac, event)
		if restarting {
			// Normally the replacement reconnects and gets the latest config.
			// Keep the fallback alive if the service manager fails to restart.
			select {
			case <-ac.done:
			case <-ctx.Done():
			case <-time.After(15 * time.Second):
				queueConfig()
			}
			return
		}
		queueConfig()
		if retryAt.IsZero() {
			return
		}
		select {
		case <-ac.done:
			return
		case <-ctx.Done():
			return
		case <-time.After(time.Until(retryAt)):
		}
	}
}

func (a *App) tryAgentUpgrade(ctx context.Context, ac *agentConn, event protocol.RegisterEvt) (bool, time.Time) {
	target := a.latestAgentVersion()
	if cmp, known := compareAgentVersions(event.AgentVersion, target); !known || cmp >= 0 {
		return false, time.Time{}
	}
	if event.Arch != "amd64" && event.Arch != "arm64" {
		return false, time.Time{}
	}
	path := filepath.Join(a.cfg.AgentsDir, "singbox-panel-agent-linux-"+event.Arch)
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		log.Printf("agent: server %d missing %s artifact for %s", ac.serverID, event.Arch, target)
		return false, time.Time{}
	}

	select {
	case a.agentUpdateSlots <- struct{}{}:
		defer func() { <-a.agentUpdateSlots }()
	case <-ctx.Done():
		return false, time.Time{}
	case <-ac.done:
		return false, time.Time{}
	}
	unlock := a.lockServerOperation(ac.serverID)
	defer unlock()
	if ctx.Err() != nil || !a.hub.isCurrentConnection(ac.serverID, ac) || target != a.latestAgentVersion() {
		return false, time.Time{}
	}

	// Keep the budget across reconnects. An accepted upgrade followed by a
	// rollback must not start another restart cycle for the same release.
	previous, _ := a.agentUpdateAttempts.Load(ac.serverID)
	attempt, _ := previous.(agentUpdateAttempt)
	if attempt.target != target {
		attempt = agentUpdateAttempt{target: target}
	} else if attempt.retryAt.IsZero() || time.Now().Before(attempt.retryAt) {
		return false, attempt.retryAt
	}
	commandCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	res, err := a.hub.sendCommandToConnection(commandCtx, ac, protocol.CmdUpdateAgent, nil)
	attempt.count++
	attempt.retryAt = time.Time{}
	if err != nil {
		if attempt.count < 3 {
			attempt.retryAt = time.Now().Add(time.Minute * time.Duration(attempt.count))
		}
		log.Printf("agent: server %d auto-update %s -> %s attempt %d failed: %v", ac.serverID, event.AgentVersion, target, attempt.count, err)
	} else {
		log.Printf("agent: server %d accepted auto-update %s -> %s", ac.serverID, event.AgentVersion, target)
	}
	a.agentUpdateAttempts.Store(ac.serverID, attempt)
	return err == nil && agentUpdatePerformed(res.Output), attempt.retryAt
}
