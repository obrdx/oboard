package authorization

import (
	"testing"

	"github.com/OboardProject/oboard/internal/model"
)

func TestGrantApprovalResolverRisk4FollowsMaxAutoApproveRisk(t *testing.T) {
	resolver := GrantApprovalResolver{}
	if got := resolver.Resolve(0, 4, false); got != ApprovalAutomatic {
		t.Fatalf("non-approval-required risk 4 = %q, want %q", got, ApprovalAutomatic)
	}
	if got := resolver.Resolve(4, 4, true); got != ApprovalAutomatic {
		t.Fatalf("risk 4 with maxAutoApproveRisk=4 = %q, want %q", got, ApprovalAutomatic)
	}
	if got := resolver.Resolve(3, 4, true); got != ApprovalRequired {
		t.Fatalf("risk 4 with maxAutoApproveRisk=3 = %q, want %q", got, ApprovalRequired)
	}
	if got := resolver.Resolve(2, 2, true); got != ApprovalAutomatic {
		t.Fatalf("risk 2 with maxAutoApproveRisk=2 = %q, want %q", got, ApprovalAutomatic)
	}
	if got := resolver.Resolve(1, 2, true); got != ApprovalRequired {
		t.Fatalf("risk 2 with maxAutoApproveRisk=1 = %q, want %q", got, ApprovalRequired)
	}
}

func TestRBACAdminOnlyAndRoleEnforcement(t *testing.T) {
	rbac := NewRBAC()
	rbac.Register("servers.read", PermissionSpec{ReadOnly: true})
	rbac.Register("servers.write", PermissionSpec{ManagementOnly: true})
	rbac.Register("settings.update", PermissionSpec{ManagementOnly: true, AdminOnly: true})

	if !rbac.Allows(model.RoleViewer, "servers.read") {
		t.Fatal("viewer must be allowed read-only non-management permission")
	}
	if rbac.Allows(model.RoleViewer, "servers.write") || rbac.Allows(model.RoleViewer, "settings.update") {
		t.Fatal("viewer must not be allowed management or admin permissions")
	}
	if !rbac.Allows(model.RoleOperator, "servers.write") {
		t.Fatal("operator must be allowed non-admin management permission")
	}
	if rbac.Allows(model.RoleOperator, "settings.update") {
		t.Fatal("operator must be denied AdminOnly permission")
	}
	if !rbac.Allows(model.RoleAdmin, "settings.update") {
		t.Fatal("admin must be allowed AdminOnly permission")
	}
	if rbac.Allows(model.RoleAdmin, "unknown.perm") {
		t.Fatal("unknown permission must deny even for admin")
	}
	if rbac.Allows(model.RoleNone, "servers.read") {
		t.Fatal("RoleNone must deny all permissions")
	}
}
