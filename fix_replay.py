import re

# 1. Update ScanService interface and add ReplayDeadTasks
with open('internal/core/service/scan_service.go', 'r', encoding='utf-8') as f:
    code = f.read()

if 'ReplayDeadTasks' not in code:
    code = code.replace(
        'ResumeScan(ctx context.Context, userID uuid.UUID, id string) error',
        'ResumeScan(ctx context.Context, userID uuid.UUID, id string) error\n\tReplayDeadTasks(ctx context.Context, userID uuid.UUID, id string) error'
    )
    code += '''
func (s *scanService) ReplayDeadTasks(ctx context.Context, userID uuid.UUID, id string) error {
	scan, err := s.repo.GetByID(ctx, id, userID.String())
	if err != nil {
		return errors.New("phiên quét không tồn tại hoặc không có quyền truy cập")
	}

	if scan.Status != domain.StatusFailed && scan.Status != domain.StatusCompleted && scan.Status != domain.StatusAborted {
		return errors.New("chỉ có thể replay tác vụ thất bại cho các phiên quét đã kết thúc hoặc thất bại")
	}

	return s.repo.ReplayDeadTasksForScan(ctx, id)
}
'''
    with open('internal/core/service/scan_service.go', 'w', encoding='utf-8') as f:
        f.write(code)

# 2. Add ReplayDeadTasks to scan_handler.go
with open('internal/core/handler/scan_handler.go', 'r', encoding='utf-8') as f:
    code = f.read()

if 'ReplayDeadTasks' not in code:
    code += '''
func (h *ScanHandler) ReplayDeadTasks(c *gin.Context) {
	scanID := c.Param("id")
	userIDStr := c.GetString("user_id")
	userID, _ := uuid.Parse(userIDStr)

	err := h.scanService.ReplayDeadTasks(c.Request.Context(), userID, scanID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "Đã đẩy các tác vụ thất bại vào hàng đợi Replay thành công.",
	})
}
'''
    with open('internal/core/handler/scan_handler.go', 'w', encoding='utf-8') as f:
        f.write(code)

# 3. Add to API routes in main.go
with open('cmd/api/main.go', 'r', encoding='utf-8') as f:
    code = f.read()

if 'POST("/:id/replay"' not in code:
    code = code.replace(
        'scans.POST("/:id/resume", scanHandler.ResumeScan)',
        'scans.POST("/:id/resume", scanHandler.ResumeScan)\n\t\t\tscans.POST("/:id/replay", scanHandler.ReplayDeadTasks)'
    )
    with open('cmd/api/main.go', 'w', encoding='utf-8') as f:
        f.write(code)

