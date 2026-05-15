(function(){
  const MODAL_ID = 'avatarCropModal';
  let currentInput = null;
  let currentHidden = null;
  let currentPreview = null;
  let imgEl, areaEl, zoomEl, applyBtn, cancelBtn, changeBtn;
  let sourceImage = new Image();
  let imgUrl = '';
  let zoom = 1;
  let panX = 0;
  let panY = 0;
  let dragging = false;
  let startX = 0;
  let startY = 0;
  let startPanX = 0;
  let startPanY = 0;
  let naturalW = 0;
  let naturalH = 0;
  let baseScale = 1;

  function injectStyles(){
    if(document.getElementById('avatarCropStyles')) return;
    const style = document.createElement('style');
    style.id = 'avatarCropStyles';
    style.textContent = `
      .avatar-crop-modal{position:fixed;inset:0;z-index:9999;display:none;align-items:center;justify-content:center;padding:18px;background:rgba(3,18,42,.62);backdrop-filter:blur(8px)}
      .avatar-crop-modal.show{display:flex}
      .avatar-crop-card{width:min(440px,100%);background:#fff;border-radius:28px;box-shadow:0 28px 90px rgba(0,0,0,.28);border:1px solid rgba(255,255,255,.6);overflow:hidden;color:#071b37;font-family:inherit}
      .avatar-crop-head{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;padding:20px 22px 12px}
      .avatar-crop-head h3{margin:0;font-size:1.15rem;font-weight:950;letter-spacing:-.04em;color:#082f63}
      .avatar-crop-head p{margin:4px 0 0;color:#6f86a6;font-size:.78rem;line-height:1.5;font-weight:750}
      .avatar-crop-close{border:0;background:#eef6ff;color:#0d6efd;border-radius:14px;width:38px;height:38px;font-weight:950;cursor:pointer;font-size:1.1rem}
      .avatar-crop-body{padding:10px 22px 22px}
      .avatar-crop-area{width:min(310px,78vw);height:min(310px,78vw);margin:0 auto;position:relative;overflow:hidden;border-radius:26px;background:linear-gradient(135deg,#dbeafe,#f8fbff);touch-action:none;user-select:none}
      .avatar-crop-area img{position:absolute;left:0;top:0;max-width:none;user-select:none;-webkit-user-drag:none;transform-origin:0 0;will-change:transform;width:auto;height:auto}
      .avatar-crop-mask{pointer-events:none;position:absolute;inset:0;background:radial-gradient(circle at center,transparent 0 49.5%,rgba(3,18,42,.62) 50%);box-shadow:inset 0 0 0 2px rgba(255,255,255,.35)}
      .avatar-crop-ring{pointer-events:none;position:absolute;inset:0;margin:auto;width:76%;height:76%;border-radius:50%;border:3px solid #fff;box-shadow:0 0 0 999px rgba(3,18,42,.22),0 12px 30px rgba(0,0,0,.18)}
      .avatar-crop-controls{margin-top:18px;display:grid;gap:14px}
      .avatar-crop-zoom{display:grid;grid-template-columns:auto 1fr;gap:12px;align-items:center;color:#526d88;font-size:.82rem;font-weight:900}
      .avatar-crop-zoom input{width:100%;accent-color:#0d6efd}
      .avatar-crop-actions{display:grid;grid-template-columns:1fr 1fr;gap:10px}
      .avatar-crop-btn{border:0;border-radius:16px;padding:12px 14px;font:inherit;font-weight:950;cursor:pointer}
      .avatar-crop-btn.secondary{background:#eef6ff;color:#0d6efd}
      .avatar-crop-btn.primary{background:linear-gradient(135deg,#0d6efd,#7c3aed);color:#fff;box-shadow:0 14px 30px rgba(13,110,253,.24)}
      .avatar-crop-help{text-align:center;margin-top:10px;color:#7891ac;font-size:.72rem;font-weight:750;line-height:1.45}
      .profile-avatar,.profile-photo{cursor:pointer}.profile-avatar .cam,.profile-camera{pointer-events:none}
    `;
    document.head.appendChild(style);
  }

  function injectModal(){
    let modal = document.getElementById(MODAL_ID);
    if(modal) return modal;
    modal = document.createElement('div');
    modal.id = MODAL_ID;
    modal.className = 'avatar-crop-modal';
    modal.innerHTML = `
      <div class="avatar-crop-card" role="dialog" aria-modal="true" aria-label="Sesuaikan foto profil">
        <div class="avatar-crop-head">
          <div><h3>Sesuaikan Foto Profil</h3><p>Geser foto, atur zoom, lalu pakai area lingkaran sebagai avatar.</p></div>
          <button class="avatar-crop-close" type="button" data-avatar-crop-close>×</button>
        </div>
        <div class="avatar-crop-body">
          <div class="avatar-crop-area" data-avatar-crop-area>
            <img alt="Preview crop" data-avatar-crop-img>
            <div class="avatar-crop-mask"></div>
            <div class="avatar-crop-ring"></div>
          </div>
          <div class="avatar-crop-controls">
            <label class="avatar-crop-zoom"><span>Zoom</span><input data-avatar-crop-zoom type="range" min="1" max="3" step="0.01" value="1"></label>
            <div class="avatar-crop-actions">
              <button type="button" class="avatar-crop-btn secondary" data-avatar-crop-change>Pilih Ulang</button>
              <button type="button" class="avatar-crop-btn primary" data-avatar-crop-apply>Pakai Foto Ini</button>
            </div>
            <div class="avatar-crop-help">Area terang berbentuk lingkaran adalah hasil foto profil.</div>
          </div>
        </div>
      </div>`;
    document.body.appendChild(modal);
    imgEl = modal.querySelector('[data-avatar-crop-img]');
    areaEl = modal.querySelector('[data-avatar-crop-area]');
    zoomEl = modal.querySelector('[data-avatar-crop-zoom]');
    applyBtn = modal.querySelector('[data-avatar-crop-apply]');
    cancelBtn = modal.querySelector('[data-avatar-crop-close]');
    changeBtn = modal.querySelector('[data-avatar-crop-change]');
    cancelBtn.addEventListener('click', closeModal);
    modal.addEventListener('click', function(e){ if(e.target === modal) closeModal(); });
    changeBtn.addEventListener('click', function(){ closeModal(); if(currentInput) currentInput.click(); });
    applyBtn.addEventListener('click', applyCrop);
    zoomEl.addEventListener('input', function(){ zoom = Number(zoomEl.value || 1); constrainPan(); renderImage(); });
    areaEl.addEventListener('pointerdown', onPointerDown);
    areaEl.addEventListener('pointermove', onPointerMove);
    areaEl.addEventListener('pointerup', onPointerUp);
    areaEl.addEventListener('pointercancel', onPointerUp);
    window.addEventListener('resize', function(){ if(modal.classList.contains('show')) resetView(false); });
    return modal;
  }

  function getAreaSize(){ return areaEl.getBoundingClientRect().width || 300; }

  function resetView(resetZoom){
    const d = getAreaSize();
    baseScale = Math.max(d / naturalW, d / naturalH);
    if(resetZoom){ zoom = 1; zoomEl.value = '1'; panX = 0; panY = 0; }
    constrainPan();
    renderImage();
  }

  function renderImage(){
    if(!naturalW || !naturalH) return;
    const d = getAreaSize();
    const drawW = naturalW * baseScale * zoom;
    const drawH = naturalH * baseScale * zoom;
    const left = ((d - drawW) / 2) + panX;
    const top = ((d - drawH) / 2) + panY;
    imgEl.style.width = drawW + 'px';
    imgEl.style.height = drawH + 'px';
    imgEl.style.transform = 'translate(' + left + 'px,' + top + 'px)';
  }

  function constrainPan(){
    if(!naturalW || !naturalH) return;
    const d = getAreaSize();
    const drawW = naturalW * baseScale * zoom;
    const drawH = naturalH * baseScale * zoom;
    let left = ((d - drawW) / 2) + panX;
    let top = ((d - drawH) / 2) + panY;
    if(drawW <= d){ left = (d - drawW) / 2; } else { left = Math.min(0, Math.max(d - drawW, left)); }
    if(drawH <= d){ top = (d - drawH) / 2; } else { top = Math.min(0, Math.max(d - drawH, top)); }
    panX = left - ((d - drawW) / 2);
    panY = top - ((d - drawH) / 2);
  }

  function openModalForFile(input, file){
    if(!file || !file.type || !file.type.startsWith('image/')) return;
    currentInput = input;
    const form = input.closest('form');
    currentHidden = form ? form.querySelector('input[name="avatar_cropped_data"]') : null;
    currentPreview = document.querySelector(input.dataset.avatarPreview || '');
    if(currentHidden) currentHidden.value = '';
    if(imgUrl) URL.revokeObjectURL(imgUrl);
    imgUrl = URL.createObjectURL(file);
    sourceImage = new Image();
    sourceImage.onload = function(){
      naturalW = sourceImage.naturalWidth || sourceImage.width;
      naturalH = sourceImage.naturalHeight || sourceImage.height;
      imgEl.src = imgUrl;
      injectModal().classList.add('show');
      resetView(true);
    };
    sourceImage.src = imgUrl;
  }

  function closeModal(){
    if(currentInput && (!currentHidden || !currentHidden.value)){
      try{ currentInput.value = ''; }catch(_){ }
    }
    const modal = document.getElementById(MODAL_ID);
    if(modal) modal.classList.remove('show');
  }

  function onPointerDown(e){
    dragging = true;
    areaEl.setPointerCapture(e.pointerId);
    startX = e.clientX; startY = e.clientY;
    startPanX = panX; startPanY = panY;
  }
  function onPointerMove(e){
    if(!dragging) return;
    panX = startPanX + (e.clientX - startX);
    panY = startPanY + (e.clientY - startY);
    constrainPan();
    renderImage();
  }
  function onPointerUp(e){
    dragging = false;
    try{ areaEl.releasePointerCapture(e.pointerId); }catch(_){ }
  }

  function applyCrop(){
    if(!currentHidden || !naturalW || !naturalH) return closeModal();
    const d = getAreaSize();
    const drawW = naturalW * baseScale * zoom;
    const drawH = naturalH * baseScale * zoom;
    const left = ((d - drawW) / 2) + panX;
    const top = ((d - drawH) / 2) + panY;
    const scale = baseScale * zoom;
    const sx = Math.max(0, (0 - left) / scale);
    const sy = Math.max(0, (0 - top) / scale);
    const sw = Math.min(naturalW - sx, d / scale);
    const sh = Math.min(naturalH - sy, d / scale);
    const size = 512;
    const canvas = document.createElement('canvas');
    canvas.width = size;
    canvas.height = size;
    const ctx = canvas.getContext('2d');
    ctx.clearRect(0,0,size,size);
    ctx.save();
    ctx.beginPath();
    ctx.arc(size/2,size/2,size/2,0,Math.PI*2);
    ctx.closePath();
    ctx.clip();
    ctx.drawImage(sourceImage, sx, sy, sw, sh, 0, 0, size, size);
    ctx.restore();
    const dataUrl = canvas.toDataURL('image/png');
    currentHidden.value = dataUrl;
    if(currentPreview){
      const camera = currentPreview.querySelector('.cam,.profile-camera');
      let previewImg = currentPreview.querySelector('img');
      if(previewImg){
        previewImg.src = dataUrl;
      }else{
        currentPreview.textContent = '';
        previewImg = document.createElement('img');
        previewImg.src = dataUrl;
        previewImg.alt = 'Foto profil';
        currentPreview.appendChild(previewImg);
        if(camera) currentPreview.appendChild(camera);
      }
    }
    closeModal();
  }

  function init(){
    injectStyles();
    injectModal();
    document.querySelectorAll('[data-avatar-crop-input]').forEach(function(input){
      if(input.dataset.avatarCropReady === '1') return;
      input.dataset.avatarCropReady = '1';
      input.addEventListener('change', function(){
        const file = input.files && input.files[0];
        openModalForFile(input, file);
      });
      const triggerSel = input.dataset.avatarTrigger;
      if(triggerSel){
        document.querySelectorAll(triggerSel).forEach(function(trigger){
          trigger.addEventListener('click', function(){ input.click(); });
        });
      }
    });
  }

  if(document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
