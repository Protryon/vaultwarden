-- Many changes didn't move this date, so clients may have missed them. Newer dates make each sync once.
UPDATE user_revisions SET updated_at = now();
