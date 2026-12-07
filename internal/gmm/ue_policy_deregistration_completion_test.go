package gmm

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	gmm_message "github.com/free5gc/amf/internal/gmm/message"
	"github.com/free5gc/amf/internal/logger"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	ngap_message "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
)

const (
	p2PolicyID       = "completion-policy"
	p2SubscriptionID = "completion-subscription"
)

func TestUePolicyP2OtherAccessT3522(t *testing.T) {
	for _, cfg := range []struct {
		name string
		ursp *factory.Ursp
	}{
		{"enabled", &factory.Ursp{Enabled: true}}, {"disabled", &factory.Ursp{}}, {"omitted", nil},
	} {
		for _, mode := range []string{networkAcceptCompletion, "T3522"} {
			for _, target := range []uint8{ie.AccessType_3gpp, ie.AccessType_Non3gpp, ie.AccessType_3gppAndNon3gpp} {
				t.Run(cfg.name+"/"+mode+"/"+string(rune('0'+target)), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						ue, api, _, _ := continuationUe(t, cfg.ursp)
						access, other := models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS
						if target == ie.AccessType_Non3gpp {
							access, other = other, access
						}
						self := context.GetSelf()
						saved := self.T3522Cfg
						self.T3522Cfg = factory.TimerValue{Enable: true, ExpireTime: time.Second, MaxRetryTimes: 0}
						t.Cleanup(func() { self.T3522Cfg = saved })
						ran := ue.GetRanUe(access)
						ran.Ran.Conn = &exceptionalDeregistrationConn{SctpConnStub: ran.Ran.Conn.(*ngaptesting.SctpConnStub)}
						gmm_message.SendDeregistrationRequest(ran, target, false, 0)
						oldRevision := ue.UePolicyRegistrationRevision(access)
						ue.BeginUePolicyRegistrationProcedure(other)
						ue.AcceptUePolicyRegistration(other)
						ue.State[other].Set(context.Registered)
						if mode == networkAcceptCompletion {
							// Local completion succeeds; Err remains explicit about DEFERRED shared cleanup.
							require.ErrorIs(t, HandleDeregistrationAccept(ue, access, &nas_message.DeregAcceptUETerm{},
								ue.AdmitUePolicyNas(access)), context.ErrUePolicyStale)
						} else {
							<-time.After(2 * time.Second)
							synctest.Wait()
						}
						require.Equal(t, oldRevision, ue.UePolicyRegistrationRevision(access))
						require.True(t, ue.State[access].Is(context.Deregistered))
						require.True(t, ue.State[other].Is(context.Registered))
						require.True(t, ue.CompleteUePolicyDeregistrationRelease(ran))
						require.False(t, ue.GetRanUe(other).ReleasePending)
						require.False(t, ue.UePolicyAssociationSnapshot().Retired)
						synctest.Wait()
						if cfg.ursp != nil && cfg.ursp.Enabled {
							assertRegistrationIO(t, api, 1, 1, 0)
							wanted := context.UePolicyAccessNon3GPP
							if other == models.AccessType_3_GPP_ACCESS {
								wanted = context.UePolicyAccess3GPP
							}
							require.Equal(t, wanted, ue.UePolicyAssociationSnapshot().Accesses)
						} else {
							assertRegistrationIO(t, api, 0, 0, 0)
						}
						// The same response cannot start a second release/cleanup.
						require.ErrorIs(t, HandleDeregistrationAccept(ue, access, &nas_message.DeregAcceptUETerm{}),
							context.ErrUePolicyStale)
					})
				})
			}
		}
	}
}

func TestUePolicyP2AcceptExpirySingleClaim(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &registrationIntegrationConsumer{}
		ue, _, _ := integrationCoordinator(t, &factory.Ursp{Enabled: true}, api)
		integrationAccept(t, ue, ie.RegType_InitialReg)
		integrationComplete(t, ue)
		synctest.Wait()
		access := models.AccessType_3_GPP_ACCESS
		self := context.GetSelf()
		saved := self.T3522Cfg
		self.T3522Cfg = factory.TimerValue{Enable: false}
		t.Cleanup(func() { self.T3522Cfg = saved })
		ran := ue.GetRanUe(access)
		conn := &exceptionalDeregistrationConn{SctpConnStub: new(ngaptesting.SctpConnStub)}
		ran.Ran.Conn = conn
		gmm_message.SendDeregistrationRequest(ran, ie.AccessType_3gpp, false, 0)
		token := ue.NetworkUePolicyDeregistration()
		admission := ue.AdmitUePolicyNas(access)
		start, acceptDone, expiryDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
		result := make(chan error, 1)
		go func() {
			defer close(acceptDone)
			select {
			case <-start:
			case <-time.After(integrationBudget):
				return
			}
			result <- HandleDeregistrationAccept(ue, access, &nas_message.DeregAcceptUETerm{}, admission)
		}()
		go func() {
			defer close(expiryDone)
			select {
			case <-start:
			case <-time.After(integrationBudget):
				return
			}
			ue.ExpireNetworkUePolicyDeregistration(token)
		}()
		synctest.Wait()
		close(start)
		comparisonWait(t, acceptDone)
		comparisonWait(t, expiryDone)
		err := <-result
		require.True(t, err == nil || errors.Is(err, context.ErrUePolicyStale))
		require.True(t, ue.State[access].Is(context.Deregistered))
		conn.mu.Lock()
		releases := 0
		for _, wire := range conn.MsgList {
			msg, parseErr := ngap_message.Parse(wire)
			require.NoError(t, parseErr)
			if _, ok := msg.(*ngap_message.UEContextReleaseCommand); ok {
				releases++
			}
		}
		conn.mu.Unlock()
		require.Equal(t, 1, releases)
		require.True(t, ue.CompleteUePolicyDeregistrationRelease(ran))
		require.False(t, ue.CompleteUePolicyDeregistrationRelease(ran))
		synctest.Wait()
		assertRegistrationIO(t, api, 1, 1, 1)
	})
}

type completionOrderConn struct {
	*ngaptesting.SctpConnStub
	complete func()
}

func (c *completionOrderConn) Write(b []byte) (int, error) {
	msg, err := ngap_message.Parse(b)
	if err == nil {
		if _, ok := msg.(*ngap_message.UEContextReleaseCommand); ok {
			c.complete()
		}
	}
	return c.SctpConnStub.Write(b)
}

func TestUePolicyP2CompletionDeleteOnce(t *testing.T) {
	for _, order := range []string{"early", "late"} {
		t.Run(order, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := &registrationIntegrationConsumer{}
				ue, _, owner := integrationCoordinator(t, &factory.Ursp{Enabled: true}, api)
				integrationAccept(t, ue, ie.RegType_InitialReg)
				integrationComplete(t, ue)
				synctest.Wait()
				access := models.AccessType_3_GPP_ACCESS
				ran := ue.GetRanUe(access)
				conn := &completionOrderConn{SctpConnStub: new(ngaptesting.SctpConnStub)}
				ran.Ran.Conn = conn
				conn.complete = func() {
					if order == "early" {
						require.True(t, ue.CompleteUePolicyDeregistrationRelease(ran))
					}
				}
				request := notSwitchOff()
				request.DeregType.Switchoff = true
				require.NoError(t, DispatchGmmMessage(ue, access, 0, request))
				if order == "late" {
					require.True(t, ue.CompleteUePolicyDeregistrationRelease(ran))
				}
				require.False(t, ue.CompleteUePolicyDeregistrationRelease(ran))
				_, pooled := owner.AmfUeFindBySupi(ue.Supi)
				require.False(t, pooled)
				synctest.Wait()
				assertRegistrationIO(t, api, 1, 1, 1)
			})
		})
	}
}

func TestUePolicyP2SharedCleanupFence(t *testing.T) {
	var requests atomic.Int32
	var connMu sync.Mutex
	conns := map[net.Conn]bool{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	server.Config.ConnState = func(c net.Conn, s http.ConnState) {
		connMu.Lock()
		defer connMu.Unlock()
		if s == http.StateClosed {
			delete(conns, c)
		} else {
			conns[c] = true
		}
	}
	server.Start()
	t.Cleanup(func() {
		connMu.Lock()
		for c := range conns {
			if err := c.Close(); err != nil {
				t.Log(err)
			}
		}
		connMu.Unlock()
		server.Close()
	})
	synctest.Test(t, func(t *testing.T) {
		ue, api, _, _ := continuationUe(t, &factory.Ursp{Enabled: true})
		_, err := consumer.NewConsumer(nssaiTestApp{})
		require.NoError(t, err)
		access, other := models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS
		ue.ContextValid = true
		ue.PcfUri = server.URL
		ue.PolicyAssociationId = "old-policy"
		ue.AmPolicyAssociation = &models.Pcf_AMPolCtrl_PolicyAssociation{}
		ue.NudmSDMUri, ue.NudmUECMUri = server.URL, server.URL
		ue.SdmSubscriptionId = "old-subscription"
		ue.UeCmRegistered[access], ue.UeCmRegistered[other] = true, true
		oldSM := context.NewSmContext(5)
		oldSM.SetAccessType(access)
		oldSM.SetSmfUri(server.URL)
		oldSM.SetSmContextRef("old-sm")
		ue.StoreSmContext(5, oldSM)
		token, err := ue.BeginNetworkUePolicyDeregistration(access, ie.AccessType_3gpp)
		require.NoError(t, err)
		admission := ue.AdmitUePolicyNas(access)
		ue.BeginUePolicyRegistrationProcedure(other)
		ue.AcceptUePolicyRegistration(other)
		policy := &models.Pcf_AMPolCtrl_PolicyAssociation{}
		ue.AmPolicyAssociation = policy
		ue.PolicyAssociationId = p2PolicyID
		ue.SdmSubscriptionId = p2SubscriptionID
		fresh := context.NewSmContext(5)
		fresh.SetAccessType(other)
		fresh.SetSmfUri(server.URL)
		fresh.SetSmContextRef("new-sm")
		ue.StoreSmContext(5, fresh)
		ue.StartT3550(factory.TimerValue{ExpireTime: time.Hour}, func(int32, func() bool) {}, func() {})
		timer := ue.T3550
		require.ErrorIs(t, HandleDeregistrationAccept(ue, access, &nas_message.DeregAcceptUETerm{}, admission),
			context.ErrUePolicyStale)
		require.True(t, ue.State[access].Is(context.Deregistered))
		require.True(t, ue.WithUePolicyDeregistrationAccessCleanup(token.ForAccess(access), func() {}))
		require.False(t, ue.WithUePolicyDeregistrationCleanup(token, func() { t.Error("shared fence bypassed") }))
		require.Same(t, policy, ue.AmPolicyAssociation)
		require.Equal(t, p2PolicyID, ue.PolicyAssociationId)
		require.Equal(t, p2SubscriptionID, ue.SdmSubscriptionId)
		require.True(t, ue.UeCmRegistered[other])
		current, ok := ue.SmContextFindByPDUSessionID(5)
		require.True(t, ok)
		require.Same(t, fresh, current)
		require.Same(t, timer, ue.T3550)
		require.Zero(t, requests.Load(), "stale shared cleanup must send no NF HTTP request")
		require.False(t, ue.GetRanUe(other).ReleasePending)
		require.False(t, ue.UePolicyAssociationSnapshot().Retired)
		synctest.Wait()
		assertRegistrationIO(t, api, 1, 1, 0)
	})
}

func TestUePolicyP2BothAccessSourceRenewal(t *testing.T) {
	for _, mode := range []string{networkAcceptCompletion, "T3522"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ue, api, _, _ := continuationUe(t, &factory.Ursp{Enabled: true})
				source, other := models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS
				self := context.GetSelf()
				saved := self.T3522Cfg
				self.T3522Cfg = factory.TimerValue{Enable: true, ExpireTime: time.Second, MaxRetryTimes: 0}
				t.Cleanup(func() { self.T3522Cfg = saved })
				ran := ue.GetRanUe(source)
				ran.Ran.Conn = &exceptionalDeregistrationConn{SctpConnStub: new(ngaptesting.SctpConnStub)}
				gmm_message.SendDeregistrationRequest(ran, ie.AccessType_3gppAndNon3gpp, false, 0)
				admission := ue.AdmitUePolicyNas(source)
				ue.BeginUePolicyRegistrationProcedure(source)
				ue.AcceptUePolicyRegistration(source)
				ue.State[source].Set(context.ContextSetup)
				ue.StartT3550(factory.TimerValue{ExpireTime: time.Hour}, func(int32, func() bool) {}, func() {})
				timer := ue.T3550
				if mode == networkAcceptCompletion {
					require.ErrorIs(t, HandleDeregistrationAccept(ue, source, &nas_message.DeregAcceptUETerm{}, admission),
						context.ErrUePolicyStale)
				} else {
					<-time.After(2 * time.Second)
					synctest.Wait()
				}
				require.True(t, ue.State[source].Is(context.ContextSetup))
				require.False(t, ran.ReleasePending)
				require.Same(t, timer, ue.T3550)
				require.True(t, ue.State[other].Is(context.Deregistered))
				require.True(t, ue.CompleteUePolicyDeregistrationRelease(ue.GetRanUe(other)))
				require.False(t, ue.UePolicyAssociationSnapshot().Retired)
				require.Equal(t, context.UePolicyAccess3GPP, ue.UePolicyAssociationSnapshot().Accesses)
				synctest.Wait()
				assertRegistrationIO(t, api, 1, 1, 0)
			})
		})
	}
}

func TestUePolicyP2NetworkNFReturnProjection(t *testing.T) {
	ue := newGutiTestUe(t, true)
	_, err := consumer.NewConsumer(nssaiTestApp{})
	require.NoError(t, err)
	source, other := models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS
	ue.AttachRanUe(&context.RanUe{
		Ran:         &context.AmfRan{AnType: other, Conn: new(ngaptesting.SctpConnStub), Log: logger.NgapLog},
		RanUeNgapId: 2, AmfUeNgapId: 2, Log: logger.NgapLog,
	})
	for _, access := range []models.AccessType{source, other} {
		ue.State[access].Set(context.Registered)
		ue.BeginUePolicyRegistration(access)
	}
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	var count atomic.Int32
	var connMu sync.Mutex
	conns := map[net.Conn]bool{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		once.Do(func() { close(started) })
		select {
		case <-release:
		case <-r.Context().Done():
			return
		case <-time.After(integrationBudget):
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	server.Config.ConnState = func(c net.Conn, s http.ConnState) {
		connMu.Lock()
		defer connMu.Unlock()
		if s == http.StateClosed {
			delete(conns, c)
		} else {
			conns[c] = true
		}
	}
	server.Start()
	var releaseOnce sync.Once
	workerStarted := false
	t.Cleanup(func() {
		releaseOnce.Do(func() { close(release) })
		connMu.Lock()
		for c := range conns {
			if closeErr := c.Close(); closeErr != nil {
				t.Log(closeErr)
			}
		}
		connMu.Unlock()
		if workerStarted {
			comparisonWait(t, done)
		}
		server.Close()
	})
	old := context.NewSmContext(5)
	old.SetAccessType(source)
	old.SetSmfUri(server.URL)
	old.SetSmContextRef("old-sm")
	ue.StoreSmContext(5, old)
	self := context.GetSelf()
	saved := self.T3522Cfg
	self.T3522Cfg = factory.TimerValue{Enable: false}
	t.Cleanup(func() { self.T3522Cfg = saved })
	ran := ue.GetRanUe(source)
	gmm_message.SendDeregistrationRequest(ran, ie.AccessType_3gppAndNon3gpp, false, 0)
	admission := ue.AdmitUePolicyNas(source)
	result := make(chan error, 1)
	workerStarted = true
	go func() {
		defer close(done)
		result <- HandleDeregistrationAccept(ue, source, &nas_message.DeregAcceptUETerm{}, admission)
	}()
	comparisonWait(t, started)
	ue.BeginUePolicyRegistrationProcedure(source)
	ue.State[source].Set(context.ContextSetup)
	fresh := context.NewSmContext(5)
	fresh.SetAccessType(source)
	fresh.SetSmfUri(server.URL)
	fresh.SetSmContextRef("new-sm")
	ue.StoreSmContext(5, fresh)
	policy := &models.Pcf_AMPolCtrl_PolicyAssociation{}
	ue.AmPolicyAssociation = policy
	ue.PolicyAssociationId = p2PolicyID
	ue.SdmSubscriptionId = p2SubscriptionID
	ue.StartT3550(factory.TimerValue{ExpireTime: time.Hour}, func(int32, func() bool) {}, func() {})
	timer := ue.T3550
	releaseOnce.Do(func() { close(release) })
	comparisonWait(t, done)
	require.ErrorIs(t, <-result, context.ErrUePolicyStale)
	require.Equal(t, int32(1), count.Load(), "no subsequent NF cleanup after the revision changed")
	current, ok := ue.SmContextFindByPDUSessionID(5)
	require.True(t, ok)
	require.Same(t, fresh, current)
	require.Same(t, policy, ue.AmPolicyAssociation)
	require.Equal(t, p2PolicyID, ue.PolicyAssociationId)
	require.Equal(t, p2SubscriptionID, ue.SdmSubscriptionId)
	require.Same(t, timer, ue.T3550)
	require.False(t, ran.ReleasePending)
	require.True(t, ue.State[source].Is(context.ContextSetup))
	require.True(t, ue.State[other].Is(context.Deregistered))
	require.True(t, ue.CompleteUePolicyDeregistrationRelease(ue.GetRanUe(other)))
	require.False(t, ue.UePolicyAssociationSnapshot().Retired)
}

func TestUePolicyP2ImplicitPreservesOtherRegistration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ue, api, _, _ := continuationUe(t, &factory.Ursp{Enabled: true})
		access, other := models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS
		revision := ue.UePolicyRegistrationRevision(access)
		require.NoError(t, ue.GetRanUe(access).Remove())
		ue.BeginUePolicyRegistrationProcedure(other)
		ue.AcceptUePolicyRegistration(other)
		ue.State[other].Set(context.ContextSetup)
		request := &nas_message.RegReq{}
		ue.RegistrationRequest = request
		ue.StartT3550(factory.TimerValue{ExpireTime: time.Hour}, func(int32, func() bool) {}, func() {})
		timer := ue.T3550
		handleImplicitDeregistrationRevision(ue, revision)
		require.True(t, ue.State[access].Is(context.Deregistered))
		require.True(t, ue.State[other].Is(context.ContextSetup))
		require.Same(t, request, ue.RegistrationRequest)
		require.Same(t, timer, ue.T3550)
		require.False(t, ue.UePolicyAssociationSnapshot().Retired)
		synctest.Wait()
		assertRegistrationIO(t, api, 1, 1, 0)
	})
}
