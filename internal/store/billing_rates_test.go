package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

func TestBillingPreviousLedgerUpgrade(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "previous.db")
	db, e := sql.Open("sqlite", path)
	if e != nil {
		t.Fatal(e)
	}
	_, e = db.Exec(`create table traffic_periods(id integer primary key autoincrement,user_id integer not null,period_key text not null,started_at text not null,ends_at text not null,upload_bytes integer not null default 0,download_bytes integer not null default 0,traffic_limit_bytes integer not null default 0,state text not null default 'active',updated_at text not null,unique(user_id,period_key));
create table traffic_reports(report_id text primary key,server_id integer not null,user_id integer not null,inbound_id integer,path_id integer,period_key text not null,upload_bytes integer not null,download_bytes integer not null,started_at text not null,ended_at text not null,created_at text not null);
insert into traffic_reports values('before',1,1,null,null,'aug',12,13,'t','t','t');
insert into traffic_periods values(1,1,'aug','t','t',240,360,600,'quota_exceeded','t');`)
	if e != nil {
		t.Fatal(e)
	}
	db.Close()
	s, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	p, e := s.GetTrafficPeriod(ctx, 1, "aug")
	if e != nil || p.Upload != 240 || p.Download != 360 || p.State != "quota_exceeded" {
		t.Fatal(p, e)
	}
	var n int64
	if e = s.db.QueryRowContext(ctx, "select billed_upload_bytes+billed_download_bytes from traffic_reports").Scan(&n); e != nil || n != 25 {
		t.Fatal(e, n)
	}
	if _, e = s.db.ExecContext(ctx, "update traffic_reports set billed_download_bytes=0"); e != nil {
		t.Fatal(e)
	}
	if e = s.Migrate(ctx); e != nil {
		t.Fatal(e)
	}
	if e = s.db.QueryRowContext(ctx, "select billed_download_bytes from traffic_reports").Scan(&n); e != nil || n != 0 {
		t.Fatal(e, n)
	}
}

func TestBillingSplitReportReplayAndLease(t *testing.T) {
	s, ctx, u, v := openTrafficLedgerFixture(t)
	defer s.Close()
	in := &model.Inbound{ServerID: v.ID, Name: "one", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 10002, Enabled: true, ConfigJSON: "{}"}
	if e := s.CreateInbound(ctx, in); e != nil {
		t.Fatal(e)
	}
	c := &BillingChange{Operation: "billing_groups.create", Actor: "test", Input: model.BillingInput{Group: model.BillingGroup{Name: "rates", Rate: 200}, Reason: "test"}, Servers: []int64{v.ID}}
	if e := s.SaveBilling(ctx, c); e != nil {
		t.Fatal(e)
	}
	first := BillingIssue{User: u.ID, Inbound: in.ID, Rate: 200, Rule: "node", Target: in.ID, Source: "core"}
	second := first
	second.Rate = 50
	second.From = 1
	ids, e := s.IssueRates(ctx, v.ID, c.ID, []BillingIssue{first, second})
	if e != nil {
		t.Fatal(e)
	}
	if e = s.ConfirmBilling(ctx, v.ID, []int64{ids[first]}); e != nil {
		t.Fatal(e)
	}
	r := v2Report("split", v.ID, u.ID, 0, 0, 0, 700)
	r.InboundID = &in.ID
	r.Billing = []model.BillingMark{{Revision: ids[first], Rate: 200}, {Revision: ids[second], Rate: 50, Download: 300}}
	period := model.TrafficPeriod{UserID: u.ID, PeriodKey: r.PeriodKey, StartedAt: time.Now().Add(-time.Hour), EndsAt: time.Now().Add(time.Hour), Limit: 800}
	apply := func(r model.TrafficReport) string {
		out, e := s.CommitTrafficLedger(ctx, TrafficLedgerCommit{ServerID: v.ID, Periods: TrafficPeriods(period), Reports: []model.TrafficReport{r}})
		if e != nil {
			t.Fatal(e)
		}
		return out.AcceptedReports[0].Status
	}
	if apply(r) != "accepted" || apply(r) == "accepted" {
		t.Fatal("duplicate or missing charge")
	}
	r.ReportID = "invalid"
	r.FromDownloadBytes = 700
	r.ToDownloadBytes = 710
	r.Billing[1].Rate = 100
	if apply(r) != "rejected" {
		t.Fatal("unissued rate accepted")
	}
	p, e := s.GetTrafficPeriod(ctx, u.ID, r.PeriodKey)
	if e != nil || p.Download != 800 || p.State != "quota_exceeded" {
		t.Fatal(p, e)
	}
	actual, e := s.ActualPeriodBytes(ctx, u.ID, r.PeriodKey)
	if e != nil || actual != 700 {
		t.Fatal(e, actual)
	}
	lease, e := s.GetTrafficLease(ctx, v.ID, u.ID, r.PeriodKey)
	if e != nil || lease.ConsumedBytes != 800 {
		t.Fatal(e, lease)
	}
	rows, e := s.BillingUsage(ctx, u.ID)
	if e != nil || len(rows) != 2 {
		t.Fatal(e, rows)
	}
}

func TestBillingSplitRounding(t *testing.T) {
	for r := int64(1); r <= 10000; r++ {
		a, _ := charge(0, 87, r)
		b, _ := charge(87, 1123, r)
		if a+b != 1123*r/100 {
			t.Fatal(r)
		}
	}
}
