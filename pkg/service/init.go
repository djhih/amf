package service

import (
	"context"
	"io"
	"os"
	"runtime/debug"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/sirupsen/logrus"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	business_metrics "github.com/free5gc/amf/internal/metrics/business"
	"github.com/free5gc/amf/internal/ngap"
	ngap_message "github.com/free5gc/amf/internal/ngap/message"
	ngap_service "github.com/free5gc/amf/internal/ngap/service"
	"github.com/free5gc/amf/internal/sbi"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/internal/sbi/processor"
	callback "github.com/free5gc/amf/internal/sbi/processor/notifier"
	"github.com/free5gc/amf/internal/uepolicy"
	"github.com/free5gc/amf/pkg/app"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/metrics"
	"github.com/free5gc/util/metrics/utils"
)

type AmfAppInterface interface {
	app.App
	consumer.ConsumerAmf
	Consumer() *consumer.Consumer
	Processor() *processor.Processor
}

var AMF AmfAppInterface

type AmfApp struct {
	AmfAppInterface

	cfg    *factory.Config
	amfCtx *amf_context.AMFContext
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	processor     *processor.Processor
	consumer      *consumer.Consumer
	sbiServer     *sbi.Server
	metricsServer *metrics.Server
	uePolicy      *uepolicy.Coordinator
}

func NewApp(ctx context.Context, cfg *factory.Config, tlsKeyLogPath string) (*AmfApp, error) {
	if err := openapi.ConfigureHTTP2Clients(
		cfg.GetReadIdleTimeout(), cfg.GetPingTimeout(), cfg.GetTLSVerify(),
	); err != nil {
		return nil, err
	}
	amf := &AmfApp{
		cfg: cfg,
	}
	amf.SetLogEnable(cfg.GetLogEnable())
	amf.SetLogLevel(cfg.GetLogLevel())
	amf.SetReportCaller(cfg.GetLogReportCaller())

	consumer, err := consumer.NewConsumer(amf)
	if err != nil {
		return amf, err
	}
	amf.consumer = consumer

	processor, err_p := processor.NewProcessor(amf)
	if err_p != nil {
		return amf, err_p
	}
	amf.processor = processor

	amf.ctx, amf.cancel = context.WithCancel(ctx)
	amf.amfCtx = amf_context.GetSelf()

	if amf.sbiServer, err = sbi.NewServer(amf, tlsKeyLogPath); err != nil {
		return nil, err
	}

	// We launch the server only if the user specified it, but we still defined the metrics to avoid checking if
	// the metrics are enabled each time the prometheus collector are called.
	commonMetrics := map[utils.MetricTypeEnabled]bool{utils.SBI: true, utils.NAS: true, utils.NGAP: true}
	if cfg.AreMetricsEnabled() {
		if amf.metricsServer, err = metrics.NewServer(
			getInitMetrics(cfg, commonMetrics, getCustomMetrics(cfg)), tlsKeyLogPath, logger.InitLog, cfg.GetIdleTimeout(),
		); err != nil {
			return nil, err
		}
	}

	AMF = amf

	return amf, nil
}

func getCustomMetrics(cfg *factory.Config) map[utils.MetricTypeEnabled][]prometheus.Collector {
	customMetrics := make(map[utils.MetricTypeEnabled][]prometheus.Collector)

	customMetrics[business_metrics.CM_STATE_METRICS] = business_metrics.GetUECMHandlerMetrics(
		cfg.GetMetricsNamespace())

	business_metrics.EnableUeCmMetrics()

	customMetrics[business_metrics.HANDOVER_METRICS] = business_metrics.GetHandoverHandlerMetrics(
		cfg.GetMetricsNamespace())

	business_metrics.EnableHandoverMetrics()

	customMetrics[business_metrics.PDU_METRICS] = business_metrics.GetPDUHandlerMetrics(
		cfg.GetMetricsNamespace())

	business_metrics.EnablePduMetrics()

	customMetrics[business_metrics.GMM_STATE_METRICS] = business_metrics.GetGMMStatesHandlerMetrics(
		cfg.GetMetricsNamespace())

	business_metrics.EnableGmmStateMetrics()

	customMetrics[business_metrics.UE_CONNECTIVITY_METRICS] = business_metrics.GetUEHandlerMetrics(
		cfg.GetMetricsNamespace())

	business_metrics.EnableUeConnectivityMetrics()

	return customMetrics
}

func getInitMetrics(
	cfg *factory.Config,
	commonMetrics map[utils.MetricTypeEnabled]bool,
	customMetrics map[utils.MetricTypeEnabled][]prometheus.Collector,
) metrics.InitMetrics {
	metricsInfo := metrics.Metrics{
		BindingIPv4: cfg.GetMetricsBindingAddr(),
		Scheme:      cfg.GetMetricsScheme(),
		Namespace:   cfg.GetMetricsNamespace(),
		Port:        cfg.GetMetricsPort(),
		Tls: metrics.Tls{
			Key: cfg.GetMetricsCertKeyPath(),
			Pem: cfg.GetMetricsCertPemPath(),
		},
	}

	return metrics.NewInitMetrics(metricsInfo, "amf", commonMetrics, customMetrics)
}

func (a *AmfApp) SetLogEnable(enable bool) {
	logger.MainLog.Infof("Log enable is set to [%v]", enable)
	if enable && logger.Log.Out == os.Stderr {
		return
	} else if !enable && logger.Log.Out == io.Discard {
		return
	}

	a.cfg.SetLogEnable(enable)
	if enable {
		logger.Log.SetOutput(os.Stderr)
	} else {
		logger.Log.SetOutput(io.Discard)
	}
}

func (a *AmfApp) SetLogLevel(level string) {
	lvl, err := logrus.ParseLevel(level)
	if err != nil {
		logger.MainLog.Warnf("Log level [%s] is invalid", level)
		return
	}

	logger.MainLog.Infof("Log level is set to [%s]", level)
	if lvl == logger.Log.GetLevel() {
		return
	}

	a.cfg.SetLogLevel(level)
	logger.Log.SetLevel(lvl)
}

func (a *AmfApp) SetReportCaller(reportCaller bool) {
	logger.MainLog.Infof("Report Caller is set to [%v]", reportCaller)
	if reportCaller == logger.Log.ReportCaller {
		return
	}

	a.cfg.SetLogReportCaller(reportCaller)
	logger.Log.SetReportCaller(reportCaller)
}

func (a *AmfApp) Start() {
	self := a.Context()
	amf_context.InitAmfContext(self)
	if err := a.Consumer().SendRegisterNFInstance(a.ctx, true); err != nil {
		logger.InitLog.Errorf("Send Register NF Instance failed: %+v", err)
		return
	}

	// Bind SBI before accepting registrations: immediate PCF callbacks and Namf
	// subscriptions must have a listening endpoint before Create is admitted.
	if err := a.sbiServer.Run(context.Background(), &a.wg); err != nil {
		logger.MainLog.Fatalf("Run SBI server failed: %v", err)
	}
	if err := a.startUePolicy(); err != nil {
		logger.MainLog.Errorf("UE policy startup failed: %v", err)
		a.CallServerStop()
		return
	}

	// Initialize NGAP worker pool and scheduler
	workerPoolSize := a.cfg.GetNgapWorkerPoolSize()
	taskBufferSize := a.cfg.GetNgapTaskBufferSize()

	logger.InitLog.Infof("Initializing NGAP worker pool with %d workers (buffer size: %d)",
		workerPoolSize, taskBufferSize)

	ngap.InitScheduler(workerPoolSize, taskBufferSize, ngap.Dispatch)

	ngapHandler := ngap_service.NGAPHandler{
		HandleMessage:         ngap.Dispatch,
		HandleNotification:    ngap.HandleSCTPNotification,
		HandleConnectionError: ngap.HandleSCTPConnError,
	}

	sctpConfig := ngap_service.NewSctpConfig(factory.AmfConfig.GetSctpConfig())
	ngap_service.Run(a.Context().NgapIpList, a.Context().NgapPort, ngapHandler, sctpConfig)
	logger.InitLog.Infoln("Server started")

	a.wg.Add(1)
	go a.listenShutdownEvent()

	if a.cfg.AreMetricsEnabled() && a.metricsServer != nil {
		go func() {
			a.metricsServer.Run(&a.wg)
		}()
	}

	a.Consumer().StartHeartbeat(a.ctx, &a.wg)

	a.WaitRoutineStopped()
}

// Used in AMF planned removal procedure
func (a *AmfApp) Terminate() {
	a.cancel()
}

func (a *AmfApp) Config() *factory.Config {
	return a.cfg
}

func (a *AmfApp) Context() *amf_context.AMFContext {
	return a.amfCtx
}

func (a *AmfApp) CancelContext() context.Context {
	return a.ctx
}

func (a *AmfApp) Consumer() *consumer.Consumer {
	return a.consumer
}

func (a *AmfApp) Processor() *processor.Processor {
	return a.processor
}

func (a *AmfApp) listenShutdownEvent() {
	defer func() {
		if p := recover(); p != nil {
			// Print stack for panic to log. Fatalf() will let program exit.
			logger.MainLog.Fatalf("panic: %v\n%s", p, string(debug.Stack()))
		}
		a.wg.Done()
	}()

	<-a.ctx.Done()
	a.terminateProcedure()
}

func (a *AmfApp) CallServerStop() {
	if a.sbiServer != nil {
		a.sbiServer.Stop()
	}
	if a.metricsServer != nil {
		a.metricsServer.Stop()
	}
}

func (a *AmfApp) WaitRoutineStopped() {
	a.wg.Wait()
	logger.MainLog.Infof("AMF App is terminated")
}

func (a *AmfApp) terminateProcedure() {
	logger.MainLog.Infof("Terminating AMF...")
	policyErr := a.shutdownUePolicy()
	a.CallServerStop()

	// TODO: forward registered UE contexts to target AMF in the same AMF set if there is one

	// ngap
	// send AMF status indication to ran to notify ran that this AMF will be unavailable
	logger.MainLog.Infof("Send AMF Status Indication to Notify RANs due to AMF terminating")
	amfSelf := a.Context()
	unavailableGuamiList := ngap_message.BuildUnavailableGUAMIList(amfSelf.ServedGuamiList)
	amfSelf.AmfRanPool.Range(func(key, value interface{}) bool {
		ran := value.(*amf_context.AmfRan)
		ngap_message.SendAMFStatusIndication(ran, unavailableGuamiList)
		return true
	})

	// Shutdown NGAP worker pool and scheduler
	logger.MainLog.Infof("Shutting down NGAP worker pool and scheduler...")
	ngap.ShutdownScheduler()

	ngap_service.Stop()

	// notify SBI subscribers before deregistering so NRF still recognizes AMF as a valid OAuth client
	callback.SendAmfStatusChangeNotify(string(models.Amf_Comm_StatusChange_UNAVAILABLE), amfSelf.ServedGuamiList)

	// no heartbeat PATCH or re-registration PUT may land after the deregistration
	a.Consumer().WaitHeartbeatStopped()

	deregisterFromNRF(a.Consumer(), policyErr)
}

type nfDeregisterer interface {
	SendDeregisterNFInstance() (*models.ProblemDetails, error)
}

// deregisterFromNRF always deregisters the NF instance on termination (TS 23.502
// V17.11.0 clause 4.17.3: "when e.g. it's about to gracefully shut down").
// Unresolved UE policy records are not persisted, so nothing can complete them
// after this process exits; keeping the stale NF profile registered would only
// make other NFs discover an AMF that is gone. The records were already logged
// by shutdownUePolicy for manual cleanup on the PCF.
func deregisterFromNRF(nrf nfDeregisterer, policyErr error) {
	if policyErr != nil {
		logger.MainLog.Warnf("AMF termination has unresolved UE policy cleanup (%v); "+
			"deregistering from NRF anyway", policyErr)
	}
	problemDetails, err_deg := nrf.SendDeregisterNFInstance()
	if problemDetails != nil {
		logger.MainLog.Errorf("Deregister NF instance Failed Problem[%+v]", problemDetails)
	} else if err_deg != nil {
		logger.MainLog.Errorf("Deregister NF instance Error[%+v]", err_deg)
	} else {
		logger.MainLog.Infof("[AMF] Deregister from NRF successfully")
	}
}

func (a *AmfApp) startUePolicy() error {
	if !a.cfg.GetUrspEnabled() {
		return nil
	}
	root, err := processor.UePolicyCallbackRoot(a.Context())
	if err != nil {
		return err
	}
	coordinator, err := uepolicy.New(a.Context(), a.cfg, a.Consumer(), uepolicy.Options{})
	if err != nil {
		return err
	}
	a.uePolicy = coordinator
	a.Context().SetUePolicyRegistrationObserver(uepolicy.NewRegistrationDriver(coordinator, root))
	a.wg.Add(1)
	go func() { defer a.wg.Done(); <-coordinator.Done() }()
	return nil
}

func (a *AmfApp) shutdownUePolicy() error {
	if a.uePolicy == nil {
		return nil
	}
	// A finite sequential upper budget includes all known cleanup records. Actual
	// cleanup runs on the bounded worker pool, with each operation limited to 5s.
	budget := 15*time.Second + time.Duration(len(a.uePolicy.Status()))*5*time.Second
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	err := a.uePolicy.Shutdown(ctx)
	if err != nil {
		records := a.uePolicy.Status()
		logger.MainLog.Errorf("UE policy shutdown incomplete; retained owner records: %d", len(records))
		for _, status := range records {
			state := status.Association.State
			if state == amf_context.UePolicyIdle || state == amf_context.UePolicyClosed {
				continue
			}
			logger.MainLog.WithField(logger.FieldSupi, status.Supi).Errorf(
				"UE policy record unresolved at shutdown: state=%s association=%q pcf=%q lastErr=%v",
				uepolicy.StateName(state), status.Association.Association.URI, status.Association.PCF.NFInstanceID,
				status.LastError)
		}
	} else {
		a.Context().SetUePolicyRegistrationObserver(nil)
	}
	return err
}
