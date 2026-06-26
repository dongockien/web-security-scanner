package executor

import (
	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/pkg/config"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/dongockien/web-security-scanner/pkg/scanner"
	"github.com/dongockien/web-security-scanner/rules"
	"go.uber.org/zap"
)

// ScanExecutor defines the contract for executing raw fuzzing vulnerability scans.
type ScanExecutor interface {
	GetModules(workload domain.WorkloadType) []ScannerModule
}

type scannerExecutor struct {
	sqliRule     *scanner.ScanRule
	sqliTimeRule *scanner.ScanRule
	xssRule      *scanner.ScanRule
	infoRule     *scanner.ScanRule
	headerRule   *scanner.HeaderRule
}

// NewScanExecutor loads fuzzer rules and creates a concrete ScanExecutor.
func NewScanExecutor(cfg *config.Config) (ScanExecutor, error) {

	sqliData, err := rules.FS.ReadFile("sqli.json")
	var sqliRule *scanner.ScanRule
	if err == nil {
		sqliRule, _ = scanner.LoadRuleFromBytes(sqliData)
	} else {
		logger.Log.Warn("ScanExecutor: Không thể tải sqli.json, fuzzer SQLi sẽ trả về kết quả rỗng", zap.Error(err))
	}

	// Sử dụng chung sqli.json cho Time-based vì file sqli_timebased.json không tồn tại
	var sqliTimeRule *scanner.ScanRule
	if err == nil {
		sqliTimeRule, _ = scanner.LoadRuleFromBytes(sqliData)
	} else {
		logger.Log.Warn("ScanExecutor: Không thể tải sqli.json cho Time-based SQLi", zap.Error(err))
	}

	xssData, err := rules.FS.ReadFile("xss.json")
	var xssRule *scanner.ScanRule
	if err == nil {
		xssRule, _ = scanner.LoadRuleFromBytes(xssData)
	} else {
		logger.Log.Warn("ScanExecutor: Không thể tải xss.json, fuzzer XSS sẽ trả về kết quả rỗng", zap.Error(err))
	}

	infoData, err := rules.FS.ReadFile("info_leak.json")
	var infoRule *scanner.ScanRule
	if err == nil {
		infoRule, _ = scanner.LoadRuleFromBytes(infoData)
	} else {
		logger.Log.Warn("ScanExecutor: Không thể tải info_leak.json, passive fuzzer Info Leak sẽ trả về kết quả rỗng", zap.Error(err))
	}

	headerData, err := rules.FS.ReadFile("headers.json")
	var headerRule *scanner.HeaderRule
	if err == nil {
		headerRule, _ = scanner.LoadHeaderRuleFromBytes(headerData)
	} else {
		logger.Log.Warn("ScanExecutor: Không thể tải headers.json, fuzzer Security Headers sẽ trả về kết quả rỗng", zap.Error(err))
	}

	return &scannerExecutor{
		sqliRule:     sqliRule,
		sqliTimeRule: sqliTimeRule,
		xssRule:      xssRule,
		infoRule:     infoRule,
		headerRule:   headerRule,
	}, nil
}

func (e *scannerExecutor) GetModules(workload domain.WorkloadType) []ScannerModule {
	switch workload {
	case domain.PassiveWorkload:
		return []ScannerModule{
			&headersModule{rule: e.headerRule},
			&infoLeakModule{rule: e.infoRule},
		}
	case domain.ActiveFastWorkload:
		return []ScannerModule{
			&xssModule{rule: e.xssRule},
			&sqliModule{rule: e.sqliRule},
		}
	case domain.ActiveSlowWorkload:
		return []ScannerModule{
			&sqliTimeModule{rule: e.sqliTimeRule},
		}
	default:
		return []ScannerModule{}
	}
}
