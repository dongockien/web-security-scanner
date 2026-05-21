import re
import json

# 1. Fix engine.go
with open('internal/worker/engine/engine.go', 'r', encoding='utf-8') as f:
    code = f.read()

code = code.replace(
    'Params:       &paramsStr,',
    'Params:       paramsStr,'
)
code = code.replace(
    'Headers:      &cookiesStr,',
    'Headers:      cookiesStr,'
)
code = code.replace(
    'PayloadVersion:  1,',
    'PayloadVersion:  "1",'
)

replace_target = '''			// [SEMANTIC COMPLETION BARRIER]
			totalTasks, activeTasks, failedTasks, err := e.repo.GetScanProgressAggregated(ctx, scanID.String())
			if err != nil {
				e.l.Warn("Lỗi truy vấn tiến độ từ DB", zap.Error(err))
				continue
			}

			// Ngăn chia cho 0 nếu chưa insert kịp
			if totalTasks == 0 {
				continue
			}

			doneCount := totalTasks - activeTasks
			percent := float64(doneCount) / float64(totalTasks) * 100

			e.l.Info(fmt.Sprintf("[SCAN_PROGRESS] %d/%d Tasks (%.2f%%) | Active: %d | Failed: %d | ScanID: %s",
				doneCount, totalTasks, percent, activeTasks, failedTasks, scanID.String()),
				zap.String("module", "engine"))

			_ = e.producer.PublishMessage("vuln-events", domain.VulnerabilityEvent{
				ScanID:    scanID,
				Type:      "scan-progress",
				Severity:  "info",
				Message:   fmt.Sprintf("%.1f%% (%d/%d Tasks)", percent, doneCount, totalTasks),
				Timestamp: time.Now(),
			})

			// [COMPLETION RULE]
			if activeTasks == 0 {
				if failedTasks > 0 {
					e.l.Warn("Scan hoàn thành với một số tác vụ thất bại", zap.Int("failed", failedTasks))
					finalStatus = "completed_with_errors"
				}
				goto COMPLETED
			}'''

replacement = '''			// [SEMANTIC COMPLETION BARRIER]
			progress, err := e.repo.GetScanProgressAggregated(ctx, scanID.String())
			if err != nil {
				e.l.Warn("Lỗi truy vấn tiến độ từ DB", zap.Error(err))
				continue
			}

			// Ngăn chia cho 0 nếu chưa insert kịp
			if progress.TotalTasks == 0 {
				continue
			}

			activeTasks := progress.PendingTasks + progress.ProcessingTasks
			failedTasks := progress.FailedTasks
			totalTasks := progress.TotalTasks

			doneCount := totalTasks - activeTasks
			percent := float64(doneCount) / float64(totalTasks) * 100

			e.l.Info(fmt.Sprintf("[SCAN_PROGRESS] %d/%d Tasks (%.2f%%) | Active: %d | Failed: %d | ScanID: %s",
				doneCount, totalTasks, percent, activeTasks, failedTasks, scanID.String()),
				zap.String("module", "engine"))

			_ = e.producer.PublishMessage("vuln-events", domain.VulnerabilityEvent{
				ScanID:    scanID,
				Type:      "scan-progress",
				Severity:  "info",
				Message:   fmt.Sprintf("%.1f%% (%d/%d Tasks)", percent, doneCount, totalTasks),
				Timestamp: time.Now(),
			})

			// [COMPLETION RULE]
			if activeTasks == 0 {
				if failedTasks > 0 {
					e.l.Warn("Scan hoàn thành với một số tác vụ thất bại", zap.Int("failed", failedTasks))
					finalStatus = "completed_with_errors"
				}
				goto COMPLETED
			}'''

code = code.replace(replace_target, replacement)

with open('internal/worker/engine/engine.go', 'w', encoding='utf-8') as f:
    f.write(code)

# 2. Fix scan_service.go
with open('internal/core/service/scan_service.go', 'r', encoding='utf-8') as f:
    code2 = f.read()

target1 = '''	kafkaTask := func() error {
		event := domain.ScanJobEvent{
			ScanID:    scan.ID,
			TargetURL: scan.TargetURL,
			Config:    scan.Config,
			CreatedAt: scan.CreatedAt,
		}'''
rep1 = '''	kafkaTask := func() error {
		var cfg domain.ScanConfig
		_ = json.Unmarshal([]byte(scan.Config), &cfg)
		event := domain.ScanJobEvent{
			ScanID:    scan.ID,
			TargetURL: scan.TargetURL,
			Config:    cfg,
			CreatedAt: scan.CreatedAt,
		}'''

target2 = '''	// 3. Tái nạp Job vào Kafka để Worker hốt lại
	event := domain.ScanJobEvent{
		ScanID:    scan.ID,
		TargetURL: scan.TargetURL,
		Config:    scan.Config,
		CreatedAt: time.Now(), // Reset thời gian gửi để Kafka ưu tiên xử lý
	}'''
rep2 = '''	// 3. Tái nạp Job vào Kafka để Worker hốt lại
	var cfg domain.ScanConfig
	_ = json.Unmarshal([]byte(scan.Config), &cfg)
	event := domain.ScanJobEvent{
		ScanID:    scan.ID,
		TargetURL: scan.TargetURL,
		Config:    cfg,
		CreatedAt: time.Now(), // Reset thời gian gửi để Kafka ưu tiên xử lý
	}'''

code2 = code2.replace(target1, rep1)
code2 = code2.replace(target2, rep2)

with open('internal/core/service/scan_service.go', 'w', encoding='utf-8') as f:
    f.write(code2)

print("Files fixed successfully")
