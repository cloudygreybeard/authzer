// Copyright 2026 cloudygreybeard
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/viper"
)

func TestReconcile_AllCurrent(t *testing.T) {
	expiry := time.Now().Add(60 * 24 * time.Hour).Format(time.RFC3339)
	input := ReconcileInput{
		Rules: []Rule{
			{Resource: "ent-a", SelfLink: "/a", Permission: "Read"},
		},
		Assignments: []Assignment{
			{ID: "ent-a", Name: "Entitlement A", ExpirationDate: expiry},
		},
		NameByID:    map[string]string{"ent-a": "Entitlement A"},
		RenewWithin: 30 * 24 * time.Hour,
		ExcludeList: map[string]bool{},
	}

	actions := Reconcile(input)
	if len(actions) != 1 {
		t.Fatalf("expected 1 action, got %d", len(actions))
	}
	if actions[0].Action != "current" {
		t.Errorf("action = %q, want %q", actions[0].Action, "current")
	}
}

func TestReconcile_ExpiringRenewal(t *testing.T) {
	tomorrow := time.Now().Add(24 * time.Hour).Format("2006-01-02")
	input := ReconcileInput{
		Rules: []Rule{
			{Resource: "ent-a", SelfLink: "/a", Permission: "Read"},
		},
		Assignments: []Assignment{
			{ID: "ent-a", Name: "Entitlement A", ExpirationDate: tomorrow},
		},
		NameByID:    map[string]string{"ent-a": "Entitlement A"},
		RenewWithin: 30 * 24 * time.Hour,
		ExcludeList: map[string]bool{},
	}

	actions := Reconcile(input)
	if len(actions) != 1 {
		t.Fatalf("expected 1 action, got %d", len(actions))
	}
	if actions[0].Action != "renew" {
		t.Errorf("action = %q, want %q", actions[0].Action, "renew")
	}
}

func TestReconcile_MissingRequest(t *testing.T) {
	input := ReconcileInput{
		Rules: []Rule{
			{Resource: "ent-missing", SelfLink: "/missing", Permission: "Read"},
		},
		Assignments: []Assignment{},
		NameByID:    map[string]string{},
		RenewWithin: 30 * 24 * time.Hour,
		ExcludeList: map[string]bool{},
	}

	actions := Reconcile(input)
	if len(actions) != 1 {
		t.Fatalf("expected 1 action, got %d", len(actions))
	}
	if actions[0].Action != "request" {
		t.Errorf("action = %q, want %q", actions[0].Action, "request")
	}
}

func TestReconcile_Excluded(t *testing.T) {
	input := ReconcileInput{
		Rules: []Rule{
			{Resource: "ent-a", SelfLink: "/a", Permission: "Read"},
		},
		Assignments: []Assignment{
			{ID: "ent-a", Name: "Entitlement A", ExpirationDate: "2027-01-01"},
		},
		NameByID:    map[string]string{"ent-a": "Entitlement A"},
		RenewWithin: 30 * 24 * time.Hour,
		ExcludeList: map[string]bool{"entitlement a": true},
	}

	actions := Reconcile(input)
	if len(actions) != 1 {
		t.Fatalf("expected 1 action, got %d", len(actions))
	}
	if actions[0].Action != "excluded" {
		t.Errorf("action = %q, want %q", actions[0].Action, "excluded")
	}
}

func TestReconcile_UndeclaredExpiring(t *testing.T) {
	tomorrow := time.Now().Add(24 * time.Hour).Format("2006-01-02")
	tests := []struct {
		name    string
		include bool
		exclude map[string]bool
		action  string
	}{
		{name: "declared only by default", action: "skipped"},
		{name: "include all", include: true, action: "renew"},
		{name: "exclusion wins over include all", include: true, exclude: map[string]bool{"extra": true}, action: "excluded"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			actions := Reconcile(ReconcileInput{
				Assignments: []Assignment{
					{Kind: "Resource", ID: "ent-extra", Name: "Extra", Role: "Read", SelfLink: "/extra", ExpirationDate: tomorrow},
				},
				RenewWithin:       30 * 24 * time.Hour,
				ExcludeList:       tt.exclude,
				IncludeUndeclared: tt.include,
			})
			if len(actions) != 1 || actions[0].Action != tt.action {
				t.Fatalf("expected one %q action, got %+v", tt.action, actions)
			}
			if got := len(ActionableItems(actions)); got != map[bool]int{true: 1, false: 0}[tt.action == "renew"] {
				t.Fatalf("actionable items = %d for %q", got, tt.action)
			}
			if tt.action != "renew" {
				return
			}
			if rule := actions[0].Rule; rule.Resource != "ent-extra" || rule.Permission != "Read" || rule.SelfLink != "/extra" || rule.Kind != "Resource" {
				t.Errorf("renewal rule does not identify the existing assignment: %+v", rule)
			}
		})
	}
}

func TestReconcile_TargetedForcesRenewal(t *testing.T) {
	input := ReconcileInput{
		Rules: []Rule{
			{Resource: "ent-a", SelfLink: "/a", Permission: "Read"},
		},
		Assignments: []Assignment{
			{ID: "ent-a", Name: "Entitlement A", ExpirationDate: "2027-01-01"},
		},
		NameByID:    map[string]string{"ent-a": "Entitlement A"},
		RenewWithin: 30 * 24 * time.Hour,
		ExcludeList: map[string]bool{},
		Targeted:    []string{"Entitlement A"},
	}

	actions := Reconcile(input)
	if len(actions) != 1 {
		t.Fatalf("expected 1 action, got %d", len(actions))
	}
	if actions[0].Action != "renew" {
		t.Errorf("action = %q, want %q (targeted should force renewal)", actions[0].Action, "renew")
	}
}

func TestActionableItems(t *testing.T) {
	actions := []ReconcileAction{
		{Action: "renew"},
		{Action: "current"},
		{Action: "request"},
		{Action: "excluded"},
	}

	actionable := ActionableItems(actions)
	if len(actionable) != 2 {
		t.Fatalf("expected 2 actionable, got %d", len(actionable))
	}
	if actionable[0].Action != "renew" {
		t.Errorf("[0] = %q", actionable[0].Action)
	}
	if actionable[1].Action != "request" {
		t.Errorf("[1] = %q", actionable[1].Action)
	}
}

func TestCountByAction(t *testing.T) {
	actions := []ReconcileAction{
		{Action: "renew"},
		{Action: "renew"},
		{Action: "current"},
		{Action: "request"},
		{Action: "excluded"},
	}

	counts := CountByAction(actions)
	if counts["renew"] != 2 {
		t.Errorf("renew = %d, want 2", counts["renew"])
	}
	if counts["current"] != 1 {
		t.Errorf("current = %d, want 1", counts["current"])
	}
	if counts["request"] != 1 {
		t.Errorf("request = %d, want 1", counts["request"])
	}
}

func TestReconcile_NoSelfLinkSkipped(t *testing.T) {
	input := ReconcileInput{
		Rules: []Rule{
			{Resource: "no-link", Permission: "Read"},
		},
		Assignments: []Assignment{},
		NameByID:    map[string]string{},
		RenewWithin: 30 * 24 * time.Hour,
		ExcludeList: map[string]bool{},
	}

	actions := Reconcile(input)
	if len(actions) != 0 {
		t.Errorf("expected 0 actions (no selfLink), got %d", len(actions))
	}
}

func runApplyClientJSON(t *testing.T, memberships []Assignment, rules []Rule, includeAll bool) ApplyData {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	cacheDir := cacheDirectory()
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeMembershipsCache(filepath.Join(cacheDir, "memberships-cache.yaml"), memberships); err != nil {
		t.Fatal(err)
	}

	stdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	runErr := runApplyClient(rules, "test", 30, "test-group", "json", "", nil, includeAll)
	_ = w.Close()
	os.Stdout = stdout
	if runErr != nil {
		t.Fatalf("runApplyClient: %v", runErr)
	}

	var out struct {
		Data ApplyData `json:"data"`
	}
	if err := json.NewDecoder(r).Decode(&out); err != nil {
		t.Fatalf("decode output: %v", err)
	}
	return out.Data
}

func TestApplyClientMatchesPolicyByResourceID(t *testing.T) {
	expiry := time.Now().Add(24 * time.Hour).Format(time.RFC3339)
	data := runApplyClientJSON(t, []Assignment{
		{Kind: "Resource", ID: "res-a", Name: "Resource A", Role: "Read", ExpirationDate: expiry},
		{Kind: "Group", ID: "group-a", Name: "group-a"},
	}, []Rule{{Resource: "res-a", Permission: "Read", SelfLink: "/a"}}, false)

	if len(data.Items) != 1 {
		t.Fatalf("expected one action, got %+v", data.Items)
	}
	if got := data.Items[0]; got.Action != "renew" || got.Reason != "expiring" || got.ID != "res-a" {
		t.Fatalf("expected declared renewal matched by ID, got %+v", got)
	}
}

func TestApplyClientIncludeUndeclared(t *testing.T) {
	expiry := time.Now().Add(24 * time.Hour).Format(time.RFC3339)
	memberships := []Assignment{{Kind: "Resource", ID: "res-extra", Name: "Extra", Role: "Read", ExpirationDate: expiry}}
	for _, tt := range []struct {
		include bool
		action  string
		renew   int
	}{
		{include: false, action: "none", renew: 0},
		{include: true, action: "renew", renew: 1},
	} {
		data := runApplyClientJSON(t, memberships, nil, tt.include)
		if len(data.Items) != 1 || data.Items[0].Action != tt.action || data.Summary.Renew != tt.renew {
			t.Fatalf("include=%v: expected action %q and %d renewals, got %+v", tt.include, tt.action, tt.renew, data)
		}
	}
}

func TestIncludeUndeclaredSetting(t *testing.T) {
	t.Cleanup(viper.Reset)
	for value, want := range map[string]bool{"": false, "declared": false, "all": true, " ALL ": true} {
		viper.Set("include", value)
		got, err := includeUndeclared()
		if err != nil || got != want {
			t.Errorf("include=%q: got %v, %v; want %v", value, got, err, want)
		}
	}
	viper.Set("include", "undeclared")
	if _, err := includeUndeclared(); err == nil {
		t.Error("expected an error for an unknown include value")
	}
}
