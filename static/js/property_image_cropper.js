(function () {
    'use strict';

    const TARGET_RATIO = 16 / 9;
    const RATIO_TOLERANCE = 0.08;
    const EXPORT_MAX_WIDTH = 1600;
    const EXPORT_MIN_WIDTH = 640;
    const EXPORT_QUALITY = 0.88;
    const MAX_IMAGE_FILE_SIZE = 10 * 1024 * 1024;
    const MAX_IMAGE_DIMENSION = 8000;
    const MAX_IMAGE_PIXELS = 25000000;
    const ALLOWED_MIME_TYPES = ['image/jpeg', 'image/png', 'image/webp'];

    function initPropertyImageCropper() {
        const form = document.getElementById('property-form');
        const input = document.getElementById('property-images-input');
        const statusEl = document.getElementById('property-images-status');
        const previewEl = document.getElementById('property-images-preview');
        const modal = document.getElementById('property-crop-modal');

        if (!form || !input || !statusEl || !previewEl || !modal) return;

        const canvas = document.getElementById('property-crop-canvas');
        const ctx = canvas ? canvas.getContext('2d') : null;
        const zoomRange = document.getElementById('crop-zoom-range');
        const zoomValueEl = document.getElementById('crop-zoom-value');
        const cropFileNameEl = document.getElementById('crop-file-name');
        const applyBtn = document.getElementById('crop-apply-btn');
        const cancelBtn = document.getElementById('crop-cancel-btn');
        const closeBtn = document.getElementById('crop-close-btn');
        const resetBtn = document.getElementById('crop-reset-btn');

        /** @type {Array<{id: string, file: File, objectUrl: string, width: number, height: number, needsCrop: boolean, cropped: boolean}>} */
        let queuedItems = [];
        let idCounter = 0;
        let canSyncInputFiles = true;
        let queueModified = false;
        let lastValidationWarning = '';
        let isSubmittingFallback = false;

        // Estado do modal de recorte
        let activeItemId = null;
        let activeImage = null;
        let panX = 0;
        let panY = 0;
        let zoom = 1.0;
        let isDragging = false;
        let dragStartX = 0;
        let dragStartY = 0;
        let panStartX = 0;
        let panStartY = 0;

        function refreshIcons() {
            if (window.lucide && typeof window.lucide.createIcons === 'function') {
                window.lucide.createIcons();
            }
        }

        function syncInputFiles() {
            if (typeof DataTransfer === 'undefined') {
                canSyncInputFiles = false;
                return false;
            }
            try {
                const dt = new DataTransfer();
                queuedItems.forEach(function (item) {
                    if (item && item.file) {
                        dt.items.add(item.file);
                    }
                });
                input.files = dt.files;
                canSyncInputFiles = true;
                return true;
            } catch (err) {
                // Fallback silencioso caso o navegador bloqueie escrita programática em input.files
                canSyncInputFiles = false;
                return false;
            }
        }

        function updateStatusText() {
            let statusText = '';
            if (queuedItems.length === 0) {
                statusText = 'Nenhuma imagem selecionada';
            } else {
                const pendingAdjust = queuedItems.filter(function (item) {
                    return item.needsCrop && !item.cropped;
                }).length;
                const baseText = queuedItems.length === 1
                    ? '1 imagem selecionada'
                    : queuedItems.length + ' imagens selecionadas';
                statusText = pendingAdjust > 0
                    ? baseText + ' (' + pendingAdjust + ' fora de 16:9)'
                    : baseText;
            }

            if (lastValidationWarning) {
                statusEl.textContent = queuedItems.length > 0
                    ? statusText + ' — ' + lastValidationWarning
                    : lastValidationWarning;
                statusEl.classList.add('text-amber-700');
                statusEl.classList.remove('text-slate-500');
            } else {
                statusEl.textContent = statusText;
                statusEl.classList.remove('text-amber-700');
                statusEl.classList.add('text-slate-500');
            }
        }

        function checkNeedsCrop(width, height) {
            if (!width || !height) return false;
            const ratio = width / height;
            return Math.abs(ratio - TARGET_RATIO) / TARGET_RATIO > RATIO_TOLERANCE;
        }

        function isDimensionValid(width, height) {
            return width > 0
                && height > 0
                && width <= MAX_IMAGE_DIMENSION
                && height <= MAX_IMAGE_DIMENSION
                && (width * height) <= MAX_IMAGE_PIXELS;
        }

        function renderPreview() {
            previewEl.innerHTML = '';
            updateStatusText();

            if (queuedItems.length === 0) {
                previewEl.classList.add('hidden');
                return;
            }

            previewEl.classList.remove('hidden');

            queuedItems.forEach(function (item) {
                const card = document.createElement('div');
                card.className = 'border border-slate-200 rounded-xl overflow-hidden bg-slate-50 flex flex-col justify-between shadow-xs';

                const thumbWrap = document.createElement('div');
                thumbWrap.className = 'aspect-video w-full overflow-hidden bg-slate-100 relative';

                const img = document.createElement('img');
                img.src = item.objectUrl;
                img.alt = item.file.name;
                img.className = 'w-full h-full object-cover';
                thumbWrap.appendChild(img);

                if (item.cropped) {
                    const badge = document.createElement('span');
                    badge.className = 'absolute top-1.5 left-1.5 bg-emerald-600 text-white text-[10px] font-bold px-1.5 py-0.5 rounded shadow';
                    badge.textContent = '16:9 Recortada';
                    thumbWrap.appendChild(badge);
                } else if (item.needsCrop) {
                    const badge = document.createElement('span');
                    badge.className = 'absolute top-1.5 left-1.5 bg-amber-500 text-white text-[10px] font-bold px-1.5 py-0.5 rounded shadow';
                    badge.textContent = 'Ajustar 16:9';
                    thumbWrap.appendChild(badge);
                }

                const body = document.createElement('div');
                body.className = 'p-2 bg-white border-t border-slate-100 space-y-1.5';

                const nameEl = document.createElement('p');
                nameEl.className = 'text-[11px] font-medium text-slate-700 truncate';
                nameEl.title = item.file.name;
                nameEl.textContent = item.file.name;

                const metaEl = document.createElement('p');
                metaEl.className = 'text-[10px] text-slate-400 tabular-nums';
                metaEl.textContent = (item.width && item.height)
                    ? (item.width + '×' + item.height + 'px')
                    : 'Carregando...';

                const actions = document.createElement('div');
                actions.className = 'flex items-center justify-between gap-1.5 pt-0.5';

                const cropBtn = document.createElement('button');
                cropBtn.type = 'button';
                cropBtn.className = 'flex-1 px-2 py-1 text-[11px] font-semibold rounded-lg bg-[#01125B]/10 text-[#01125B] hover:bg-[#01125B] hover:text-white transition text-center';
                cropBtn.textContent = 'Recortar 16:9';
                cropBtn.addEventListener('click', function () {
                    openCropModal(item.id);
                });

                const removeBtn = document.createElement('button');
                removeBtn.type = 'button';
                removeBtn.className = 'px-2 py-1 text-[11px] font-semibold rounded-lg bg-red-50 text-red-600 hover:bg-red-600 hover:text-white transition';
                removeBtn.textContent = 'Remover';
                removeBtn.addEventListener('click', function () {
                    removeQueuedItem(item.id);
                });

                actions.appendChild(cropBtn);
                actions.appendChild(removeBtn);

                body.appendChild(nameEl);
                body.appendChild(metaEl);
                body.appendChild(actions);

                card.appendChild(thumbWrap);
                card.appendChild(body);
                previewEl.appendChild(card);
            });

            refreshIcons();
        }

        function removeQueuedItem(itemId) {
            const idx = queuedItems.findIndex(function (it) { return it.id === itemId; });
            if (idx === -1) return;
            const removed = queuedItems.splice(idx, 1)[0];
            if (removed && removed.objectUrl) {
                URL.revokeObjectURL(removed.objectUrl);
            }
            if (activeItemId === itemId) {
                closeCropModal();
            }
            queueModified = true;
            lastValidationWarning = '';
            syncInputFiles();
            renderPreview();
        }

        function enqueueFiles(fileList) {
            const rawFiles = Array.from(fileList || []);
            const hadPreviousItems = queuedItems.length > 0;
            let rejectedByType = 0;
            let rejectedBySize = 0;

            const validFiles = rawFiles.filter(function (file) {
                if (!file) return false;
                if (!ALLOWED_MIME_TYPES.includes(file.type)) {
                    rejectedByType += 1;
                    return false;
                }
                if (!(file.size > 0 && file.size <= MAX_IMAGE_FILE_SIZE)) {
                    rejectedBySize += 1;
                    return false;
                }
                return true;
            });

            if (rejectedByType > 0 || rejectedBySize > 0) {
                queueModified = true;
                if (rejectedByType > 0 && rejectedBySize > 0) {
                    lastValidationWarning = 'Alguns arquivos foram rejeitados: envie apenas JPEG, PNG ou WEBP de até 10 MB.';
                } else if (rejectedBySize > 0) {
                    lastValidationWarning = rejectedBySize === 1
                        ? 'Arquivo rejeitado: a imagem deve ter entre 1 byte e 10 MB.'
                        : rejectedBySize + ' arquivos rejeitados: cada imagem deve ter entre 1 byte e 10 MB.';
                } else {
                    lastValidationWarning = rejectedByType === 1
                        ? 'Formato inválido: envie apenas imagens JPEG, PNG ou WEBP.'
                        : rejectedByType + ' arquivos rejeitados: envie apenas imagens JPEG, PNG ou WEBP.';
                }
            } else {
                lastValidationWarning = '';
            }

            if (validFiles.length === 0) {
                syncInputFiles();
                renderPreview();
                return;
            }

            if (hadPreviousItems) {
                queueModified = true;
            }

            validFiles.forEach(function (file) {
                const objectUrl = URL.createObjectURL(file);
                const item = {
                    id: 'prop-img-' + (++idCounter),
                    file: file,
                    objectUrl: objectUrl,
                    width: 0,
                    height: 0,
                    needsCrop: false,
                    cropped: false,
                };
                queuedItems.push(item);

                const probe = new Image();
                probe.onload = function () {
                    const naturalW = probe.naturalWidth || 0;
                    const naturalH = probe.naturalHeight || 0;
                    if (!isDimensionValid(naturalW, naturalH)) {
                        const idx = queuedItems.findIndex(function (it) { return it.id === item.id; });
                        if (idx !== -1) {
                            queuedItems.splice(idx, 1);
                        }
                        if (item.objectUrl) {
                            URL.revokeObjectURL(item.objectUrl);
                        }
                        if (activeItemId === item.id) {
                            closeCropModal();
                        }
                        queueModified = true;
                        lastValidationWarning = 'Imagem rejeitada: dimensões máximas permitidas são 8000×8000 px (até 25 MP).';
                        syncInputFiles();
                        renderPreview();
                        return;
                    }
                    item.width = naturalW;
                    item.height = naturalH;
                    item.needsCrop = checkNeedsCrop(item.width, item.height);
                    renderPreview();
                };
                probe.onerror = function () {
                    item.width = 0;
                    item.height = 0;
                    item.needsCrop = false;
                    renderPreview();
                };
                probe.src = objectUrl;
            });

            syncInputFiles();
            renderPreview();
        }

        function getCropTransform(img, canvasW, canvasH, currentZoom, currentPanX, currentPanY) {
            const imgW = img.naturalWidth || canvasW;
            const imgH = img.naturalHeight || canvasH;
            const baseScale = Math.max(canvasW / imgW, canvasH / imgH);
            const scale = baseScale * currentZoom;
            const drawW = imgW * scale;
            const drawH = imgH * scale;

            const maxPanX = Math.max(0, (drawW - canvasW) / 2);
            const maxPanY = Math.max(0, (drawH - canvasH) / 2);
            const clampedPanX = Math.max(-maxPanX, Math.min(maxPanX, currentPanX));
            const clampedPanY = Math.max(-maxPanY, Math.min(maxPanY, currentPanY));

            const drawX = (canvasW - drawW) / 2 + clampedPanX;
            const drawY = (canvasH - drawH) / 2 + clampedPanY;

            return {
                scale: scale,
                drawW: drawW,
                drawH: drawH,
                drawX: drawX,
                drawY: drawY,
                panX: clampedPanX,
                panY: clampedPanY,
            };
        }

        function drawCropPreview() {
            if (!canvas || !ctx || !activeImage) return;
            const w = canvas.width;
            const h = canvas.height;

            const transform = getCropTransform(activeImage, w, h, zoom, panX, panY);
            panX = transform.panX;
            panY = transform.panY;

            ctx.clearRect(0, 0, w, h);
            ctx.fillStyle = '#0f172a';
            ctx.fillRect(0, 0, w, h);

            ctx.drawImage(
                activeImage,
                transform.drawX,
                transform.drawY,
                transform.drawW,
                transform.drawH
            );

            // Guias sutis de regra dos terços
            ctx.save();
            ctx.strokeStyle = 'rgba(255, 255, 255, 0.45)';
            ctx.lineWidth = 1;
            ctx.setLineDash([4, 4]);
            for (let i = 1; i <= 2; i++) {
                const vx = Math.round((w * i) / 3) + 0.5;
                ctx.beginPath();
                ctx.moveTo(vx, 0);
                ctx.lineTo(vx, h);
                ctx.stroke();

                const hy = Math.round((h * i) / 3) + 0.5;
                ctx.beginPath();
                ctx.moveTo(0, hy);
                ctx.lineTo(w, hy);
                ctx.stroke();
            }
            ctx.setLineDash([]);
            ctx.strokeStyle = 'rgba(255, 255, 255, 0.7)';
            ctx.lineWidth = 2;
            ctx.strokeRect(1, 1, w - 2, h - 2);
            ctx.restore();
        }

        function openCropModal(itemId) {
            const item = queuedItems.find(function (it) { return it.id === itemId; });
            if (!item || !canvas || !ctx) return;

            activeItemId = item.id;
            panX = 0;
            panY = 0;
            zoom = 1.0;
            if (zoomRange) zoomRange.value = '1';
            if (zoomValueEl) zoomValueEl.textContent = '1.0x';
            if (cropFileNameEl) cropFileNameEl.textContent = item.file.name;

            const img = new Image();
            img.onload = function () {
                const naturalW = img.naturalWidth || 0;
                const naturalH = img.naturalHeight || 0;
                if (!isDimensionValid(naturalW, naturalH)) {
                    removeQueuedItem(item.id);
                    lastValidationWarning = 'Imagem rejeitada: dimensões máximas permitidas são 8000×8000 px (até 25 MP).';
                    updateStatusText();
                    return;
                }
                activeImage = img;
                modal.classList.remove('hidden');
                modal.classList.add('flex');
                document.body.classList.add('overflow-hidden');
                drawCropPreview();
                refreshIcons();
            };
            img.src = item.objectUrl;
        }

        function closeCropModal() {
            activeItemId = null;
            activeImage = null;
            isDragging = false;
            modal.classList.add('hidden');
            modal.classList.remove('flex');
            document.body.classList.remove('overflow-hidden');
        }

        function applyCrop() {
            if (!canvas || !activeImage || !activeItemId) return;
            const itemIndex = queuedItems.findIndex(function (it) { return it.id === activeItemId; });
            if (itemIndex === -1) {
                closeCropModal();
                return;
            }

            const item = queuedItems[itemIndex];
            const w = canvas.width;
            const h = canvas.height;
            const transform = getCropTransform(activeImage, w, h, zoom, panX, panY);

            const imgW = activeImage.naturalWidth || w;
            const imgH = activeImage.naturalHeight || h;

            const srcX = Math.max(0, (0 - transform.drawX) / transform.scale);
            const srcY = Math.max(0, (0 - transform.drawY) / transform.scale);
            const srcW = Math.min(imgW - srcX, w / transform.scale);
            const srcH = Math.min(imgH - srcY, h / transform.scale);

            const exportW = Math.min(EXPORT_MAX_WIDTH, Math.max(EXPORT_MIN_WIDTH, Math.round(srcW)));
            const exportH = Math.round(exportW / TARGET_RATIO);

            const exportCanvas = document.createElement('canvas');
            exportCanvas.width = exportW;
            exportCanvas.height = exportH;
            const exportCtx = exportCanvas.getContext('2d');
            if (!exportCtx) return;

            exportCtx.fillStyle = '#ffffff';
            exportCtx.fillRect(0, 0, exportW, exportH);
            exportCtx.drawImage(
                activeImage,
                srcX,
                srcY,
                srcW,
                srcH,
                0,
                0,
                exportW,
                exportH
            );

            if (applyBtn) applyBtn.disabled = true;

            exportCanvas.toBlob(function (blob) {
                if (applyBtn) applyBtn.disabled = false;
                if (!blob) {
                    closeCropModal();
                    return;
                }

                const origName = (item.file && item.file.name) ? item.file.name : 'imagem';
                const dotIdx = origName.lastIndexOf('.');
                const rawBase = dotIdx > 0 ? origName.slice(0, dotIdx) : origName;
                const baseName = rawBase.replace(/_crop$/i, '') || 'imagem';

                const croppedFile = new File([blob], baseName + '_crop.jpg', {
                    type: 'image/jpeg',
                    lastModified: Date.now(),
                });

                const oldUrl = item.objectUrl;
                const newUrl = URL.createObjectURL(croppedFile);

                queuedItems[itemIndex] = {
                    id: item.id,
                    file: croppedFile,
                    objectUrl: newUrl,
                    width: exportW,
                    height: exportH,
                    needsCrop: false,
                    cropped: true,
                };

                if (oldUrl) {
                    URL.revokeObjectURL(oldUrl);
                }

                queueModified = true;
                lastValidationWarning = '';
                syncInputFiles();
                renderPreview();
                closeCropModal();
            }, 'image/jpeg', EXPORT_QUALITY);
        }

        // Eventos do input e formulário
        input.addEventListener('change', function () {
            enqueueFiles(input.files);
        });

        form.addEventListener('submit', async function (event) {
            if (isSubmittingFallback) {
                event.preventDefault();
                return;
            }

            syncInputFiles();

            if (!canSyncInputFiles && (queueModified || queuedItems.length > 0) && !event.defaultPrevented) {
                event.preventDefault();
                isSubmittingFallback = true;
                const previousDisabled = input.disabled;
                input.disabled = true;

                try {
                    const fd = new FormData(form);
                    const fieldName = input.name || 'images';
                    queuedItems.forEach(function (item) {
                        if (item && item.file) {
                            fd.append(fieldName, item.file, item.file.name);
                        }
                    });

                    const resp = await fetch(form.action || window.location.href, {
                        method: (form.method || 'POST').toUpperCase(),
                        body: fd,
                        credentials: 'same-origin',
                    });

                    if (resp.redirected && resp.url) {
                        window.location.href = resp.url;
                        return;
                    }

                    const html = await resp.text();
                    document.open();
                    document.write(html);
                    document.close();
                } catch (err) {
                    input.disabled = previousDisabled;
                    isSubmittingFallback = false;
                    lastValidationWarning = 'Erro ao enviar imagens. Tente novamente.';
                    updateStatusText();
                }
            }
        });

        // Eventos do modal de recorte (arrastar + zoom + botões)
        if (canvas) {
            canvas.addEventListener('pointerdown', function (e) {
                if (!activeImage) return;
                isDragging = true;
                dragStartX = e.clientX;
                dragStartY = e.clientY;
                panStartX = panX;
                panStartY = panY;
                if (canvas.setPointerCapture) {
                    try { canvas.setPointerCapture(e.pointerId); } catch (err) {}
                }
            });

            canvas.addEventListener('pointermove', function (e) {
                if (!isDragging || !activeImage) return;
                const rect = canvas.getBoundingClientRect();
                const scaleFactor = canvas.width / (rect.width || canvas.width);
                const dx = (e.clientX - dragStartX) * scaleFactor;
                const dy = (e.clientY - dragStartY) * scaleFactor;
                panX = panStartX + dx;
                panY = panStartY + dy;
                drawCropPreview();
            });

            const endDrag = function (e) {
                if (!isDragging) return;
                isDragging = false;
                if (canvas.releasePointerCapture && e && e.pointerId !== undefined) {
                    try { canvas.releasePointerCapture(e.pointerId); } catch (err) {}
                }
            };
            canvas.addEventListener('pointerup', endDrag);
            canvas.addEventListener('pointercancel', endDrag);
        }

        if (zoomRange) {
            zoomRange.addEventListener('input', function () {
                const parsed = parseFloat(zoomRange.value);
                zoom = isNaN(parsed) ? 1.0 : Math.max(1.0, Math.min(3.0, parsed));
                if (zoomValueEl) zoomValueEl.textContent = zoom.toFixed(1) + 'x';
                drawCropPreview();
            });
        }

        if (resetBtn) {
            resetBtn.addEventListener('click', function () {
                panX = 0;
                panY = 0;
                zoom = 1.0;
                if (zoomRange) zoomRange.value = '1';
                if (zoomValueEl) zoomValueEl.textContent = '1.0x';
                drawCropPreview();
            });
        }

        if (applyBtn) {
            applyBtn.addEventListener('click', applyCrop);
        }
        if (cancelBtn) {
            cancelBtn.addEventListener('click', closeCropModal);
        }
        if (closeBtn) {
            closeBtn.addEventListener('click', closeCropModal);
        }

        modal.addEventListener('click', function (e) {
            if (e.target === modal) {
                closeCropModal();
            }
        });

        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape' && !modal.classList.contains('hidden')) {
                closeCropModal();
            }
        });

        window.addEventListener('beforeunload', function () {
            queuedItems.forEach(function (item) {
                if (item && item.objectUrl) {
                    URL.revokeObjectURL(item.objectUrl);
                }
            });
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initPropertyImageCropper);
    } else {
        initPropertyImageCropper();
    }
})();
