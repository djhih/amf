package context

import "errors"

var (
	ErrUePolicyOwner     = errors.New("UE policy owner is not current or has retired")
	ErrUePolicyObserver  = errors.New("UE policy ownership observer is already installed")
	ErrUePolicyResetBusy = errors.New("UE policy coordinator is not quiescent or cleanup remains unresolved")
)

// UePolicyOwnerObserver must perform local, nonblocking work only. Notifications
// run under the ownership gate: never acquire that gate again, wait for workers,
// acquire UE/RAN locks, or perform I/O. Lock order is owner gate -> coordinator
// -> association mutex. The observer remains installed after shutdown so late
// retirement cannot silently lose cleanup responsibility.
type UePolicyOwnerObserver interface {
	UePolicyOwnerRetired(ue *AmfUe, supi string, epoch uint64)
	// Called under the ownership gate; must only inspect local state. Returning
	// nil promises stopped admission/workers and no unresolved cleanup liability.
	UePolicyResetReady() error
}

func (amf *AMFContext) SetUePolicyOwnerObserver(observer UePolicyOwnerObserver) error {
	amf.uePolicyOwnerMu.Lock()
	defer amf.uePolicyOwnerMu.Unlock()
	if amf.uePolicyOwnerObserver != nil {
		return ErrUePolicyObserver
	}
	amf.uePolicyOwnerObserver = observer
	return nil
}

// WithUePolicyOwner makes validation and the callback's local reservation one
// atomic admission boundary with Pool replacement and Remove. The SUPI is an
// immutable caller snapshot, not a concurrent read of ue.Supi. fn must not do I/O.
func (amf *AMFContext) WithUePolicyOwner(ue *AmfUe, supi string, fn func(epoch uint64) error) error {
	amf.uePolicyOwnerMu.Lock()
	defer amf.uePolicyOwnerMu.Unlock()
	current, ok := amf.UePool.Load(supi)
	if !ok || current != ue || ue.uePolicyOwnerRetired || ue.uePolicyOwnerEpoch == 0 || ue.uePolicyOwnerSupi != supi {
		return ErrUePolicyOwner
	}
	return fn(ue.uePolicyOwnerEpoch)
}

// RetireUePolicyOwner is irreversible even for temporary contexts which never
// owned a Pool entry. Removing such a context does not retire the stored owner.
func (amf *AMFContext) RetireUePolicyOwner(ue *AmfUe, supi string) {
	amf.uePolicyOwnerMu.Lock()
	defer amf.uePolicyOwnerMu.Unlock()
	amf.retireUePolicyOwnerLocked(ue, supi)
}

func (amf *AMFContext) retireUePolicyOwnerLocked(ue *AmfUe, supi string) {
	ue.uePolicyOwnerRetired = true
	ue.RetireUePolicyAssociation()
	if amf.uePolicyOwnerObserver != nil {
		amf.uePolicyOwnerObserver.UePolicyOwnerRetired(ue, supi, ue.uePolicyOwnerEpoch)
	}
}

func (amf *AMFContext) removeUePolicyOwnerFromPool(ue *AmfUe, supi string) {
	amf.uePolicyOwnerMu.Lock()
	defer amf.uePolicyOwnerMu.Unlock()
	amf.UePool.CompareAndDelete(supi, ue)
}
