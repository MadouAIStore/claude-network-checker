package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"claude-network-checker/internal/checker"
	"claude-network-checker/internal/clash"
	"claude-network-checker/internal/store"

	"github.com/egoist/mygo"
)

// BootstrapData provides initial metadata, target catalog, and user settings on startup.
type BootstrapData struct {
	OS         string                 `json:"os"`
	Arch       string                 `json:"arch"`
	Version    string                 `json:"version"`
	Config     store.AppConfig        `json:"config"`
	Categories []checker.CategoryMeta `json:"categories"`
	Targets    []checker.Target       `json:"targets"`
}

// CheckerService exposes Go network diagnostic methods to the frontend via MyGo typed IPC.
type CheckerService struct {
	mu         sync.Mutex
	store      *store.Store
	engine     *checker.Engine
	lastReport *checker.ScanReport
}

func newCheckerService() *CheckerService {
	return &CheckerService{
		engine: checker.NewEngine(),
	}
}

func (s *CheckerService) configStore() *store.Store {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.store == nil {
		dataDir, _ := mygo.App.Path(mygo.PathUserData)
		s.store = store.New(dataDir)
	}
	return s.store
}

// Bootstrap returns platform details, saved preferences, and the 63 target definitions.
func (s *CheckerService) Bootstrap() BootstrapData {
	ver := mygo.App.Version()
	if ver == "" {
		ver = "0.1.0"
	}
	return BootstrapData{
		OS:         runtime.GOOS,
		Arch:       runtime.GOARCH,
		Version:    ver,
		Config:     s.configStore().Get(),
		Categories: checker.Categories(),
		Targets:    checker.DefaultTargets(),
	}
}

// SaveConfig persists updated preferences to the user data directory.
func (s *CheckerService) SaveConfig(cfg store.AppConfig) (store.AppConfig, error) {
	st := s.configStore()
	if err := st.Save(cfg); err != nil {
		return st.Get(), fmt.Errorf("保存设置失败: %w", err)
	}
	return st.Get(), nil
}

// TestClash verifies connectivity and optional secret against a Clash / FlClash External Controller.
func (s *CheckerService) TestClash(ctx context.Context, url, secret string) (clash.VersionInfo, error) {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cli := clash.NewClient(url, secret)
	return cli.Ping(cctx)
}

// RunScan executes the full hybrid network check and streams incremental events to the page.
func (s *CheckerService) RunScan(
	ctx context.Context,
	cfg checker.ScanConfig,
	stream *mygo.Channel[checker.ScanEvent],
) (*checker.ScanReport, error) {
	rep, err := s.engine.RunScan(ctx, cfg, func(ev checker.ScanEvent) error {
		if stream == nil {
			return nil
		}
		return stream.Send(ev)
	})
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.lastReport = rep
	s.mu.Unlock()
	return rep, nil
}

// CopyReport formats the latest (or provided) report and writes it to the OS clipboard.
func (s *CheckerService) CopyReport(maskDirect bool) (string, error) {
	s.mu.Lock()
	rep := s.lastReport
	s.mu.Unlock()
	if rep == nil {
		return "", errors.New("请先运行一次网络检测")
	}
	text := checker.FormatReport(rep, maskDirect)
	mygo.Clipboard.WriteText(text)
	return text, nil
}

// SaveReportFile opens a native Save dialog and writes the Markdown report to disk.
func (s *CheckerService) SaveReportFile(ctx context.Context, maskDirect bool) (string, error) {
	s.mu.Lock()
	rep := s.lastReport
	s.mu.Unlock()
	if rep == nil {
		return "", errors.New("请先运行一次网络检测")
	}

	defaultName := fmt.Sprintf("claude-network-report-%s.md", time.Now().Format("20060102-1504"))
	path, err := mygo.Dialog.Save(mygo.SaveDialogOptions{
		Parent:      mygo.CallerWindow(ctx),
		Title:       "导出 Claude 网络检测报告",
		DefaultPath: defaultName,
		Filters: []mygo.FileFilter{
			{Name: "Markdown 报告 (*.md)", Extensions: []string{"md"}},
			{Name: "文本文件 (*.txt)", Extensions: []string{"txt"}},
		},
	})
	if err != nil || path == "" {
		return "", err
	}

	text := checker.FormatReport(rep, maskDirect)
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		return "", fmt.Errorf("写入文件失败: %w", err)
	}
	return path, nil
}

// CopyClashRules copies Clash/Mihomo split-routing rules (either abnormal items only or all 63 items) to the clipboard.
func (s *CheckerService) CopyClashRules(onlyAbnormal bool, groupName string) (int, error) {
	var selected []checker.Target
	if onlyAbnormal {
		s.mu.Lock()
		rep := s.lastReport
		s.mu.Unlock()
		if rep == nil {
			return 0, errors.New("尚未运行检测")
		}
		for _, r := range rep.Results {
			if r.Verdict != checker.VerdictPass {
				selected = append(selected, r.Target)
			}
		}
	} else {
		selected = checker.DefaultTargets()
	}

	if len(selected) == 0 {
		return 0, nil
	}
	rulesText := checker.FormatClashRules(selected, groupName)
	mygo.Clipboard.WriteText(rulesText)
	return len(selected), nil
}

// CopyText copies plain text to the OS clipboard.
func (s *CheckerService) CopyText(text string) {
	mygo.Clipboard.WriteText(text)
}

// OpenExternal opens an HTTPS link in the user's default system browser.
func (s *CheckerService) OpenExternal(rawURL string) error {
	u := strings.TrimSpace(rawURL)
	if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
		return errors.New("仅允许打开 HTTP/HTTPS 链接")
	}
	return mygo.Shell.OpenExternal(u)
}

func main() {
	svc := newCheckerService()
	mygo.Bind(svc)

	mygo.App.WhenReady(func() {
		mygo.NewWindow(mygo.WindowOptions{
			Title:           "Claude Network Checker",
			Width:           1140,
			Height:          780,
			MinWidth:        840,
			MinHeight:       600,
			BackgroundColor: "light-dark(#f5f6fa, #0d0f14)",
			StateKey:        "main",
			URL:             "/",
		})
	})

	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}
