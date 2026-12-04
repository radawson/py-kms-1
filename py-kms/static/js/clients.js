// Clients page interactions
(function() {
  'use strict';
  
  var modal = document.getElementById('details-modal');
  var overlay = document.getElementById('modal-overlay');
  var closeBtn = document.getElementById('close-modal');
  
  function openModal(data) {
    document.getElementById('modal-machine-id').textContent = data.machineId || 'N/A';
    document.getElementById('modal-sku-id').textContent = data.skuId || 'N/A';
    document.getElementById('modal-epid').textContent = data.epid || 'N/A';
    modal.classList.remove('hidden');
    document.body.style.overflow = 'hidden';
  }
  
  function closeModal() {
    modal.classList.add('hidden');
    document.body.style.overflow = '';
  }
  
  document.addEventListener('DOMContentLoaded', function() {
    // Details buttons
    document.querySelectorAll('.details-btn').forEach(function(btn) {
      btn.addEventListener('click', function() {
        openModal({
          machineId: this.dataset.machineId,
          skuId: this.dataset.skuId,
          epid: this.dataset.epid
        });
      });
    });
    
    // Close modal
    if (closeBtn) {
      closeBtn.addEventListener('click', closeModal);
    }
    if (overlay) {
      overlay.addEventListener('click', closeModal);
    }
    
    // Close on escape
    document.addEventListener('keydown', function(e) {
      if (e.key === 'Escape' && !modal.classList.contains('hidden')) {
        closeModal();
      }
    });
  });
})();
