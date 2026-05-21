import codecs

code = codecs.open('internal/core/service/scan_service.go', 'r', 'utf-8').read()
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
codecs.open('internal/core/service/scan_service.go', 'w', 'utf-8').write(code)
