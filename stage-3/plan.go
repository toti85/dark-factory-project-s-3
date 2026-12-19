package main

// buildPlan is implemented once the dependency-aware algorithm is accepted by the spec reviewer.
func (s *State) buildPlan(day int64, slots int) []Upgrade {
	return s.buildPlanStage2(day, slots)
}
