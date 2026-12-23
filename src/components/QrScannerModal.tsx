import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AlertTriangle, Camera, ImageUp, Loader2, ScanLine, X } from 'lucide-react';

type JsQrFn = typeof import('jsqr').default;
let jsQrLoader: Promise<JsQrFn> | null = null;
function loadJsQr(): Promise<JsQrFn> {
  if (!jsQrLoader) {
    jsQrLoader = import('jsqr').then((m) => m.default);
  }
  return jsQrLoader;
}

type QrScannerModalProps = {
  title?: string;
  description?: string;
  onScan: (decodedText: string) => void;
  onClose: () => void;
};

export function QrScannerModal({
  title = 'Scan Verification QR',
  description = 'Point your camera at a Vesper safety number or #k= invite QR code.',
  onScan,
  onClose,
}: QrScannerModalProps) {
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const handledRef = useRef(false);

  const [cameraState, setCameraState] = useState<'starting' | 'active' | 'unavailable'>('starting');
  const [errorText, setErrorText] = useState<string | null>(null);

  const stopCameraTracks = useCallback(() => {
    if (rafRef.current !== null) {
      window.cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    if (streamRef.current) {
      for (const track of streamRef.current.getTracks()) {
        try {
          track.stop();
        } catch {
          // ignore track stop error
        }
      }
      streamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
  }, []);

  const finishWithResult = useCallback(
    (value: string) => {
      if (handledRef.current) return;
      handledRef.current = true;
      stopCameraTracks();
      onScan(value);
    },
    [onScan, stopCameraTracks]
  );

  const handleClose = useCallback(() => {
    stopCameraTracks();
    onClose();
  }, [onClose, stopCameraTracks]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        handleClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [handleClose]);

  useEffect(() => {
    let active = true;
    let decoder: JsQrFn | null = null;

    const scanFrame = () => {
      if (!active || handledRef.current) return;
      const video = videoRef.current;
      const canvas = canvasRef.current;
      if (
        decoder &&
        video &&
        canvas &&
        video.readyState === video.HAVE_ENOUGH_DATA &&
        video.videoWidth > 0
      ) {
        canvas.width = video.videoWidth;
        canvas.height = video.videoHeight;
        const ctx = canvas.getContext('2d', { willReadFrequently: true });
        if (ctx) {
          ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
          const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
          const code = decoder(imageData.data, imageData.width, imageData.height, {
            inversionAttempts: 'dontInvert',
          });
          if (code && code.data) {
            finishWithResult(code.data);
            return;
          }
        }
      }
      rafRef.current = window.requestAnimationFrame(scanFrame);
    };

    const startCamera = async () => {
      decoder = await loadJsQr();
      if (!active) return;
      if (
        typeof navigator === 'undefined' ||
        !navigator.mediaDevices ||
        typeof navigator.mediaDevices.getUserMedia !== 'function'
      ) {
        if (active) {
          setCameraState('unavailable');
          setErrorText('Camera access is unavailable in this browser. You can upload a QR image instead.');
        }
        return;
      }

      try {
        const stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: 'environment' },
          audio: false,
        });
        if (!active) {
          stream.getTracks().forEach((t) => t.stop());
          return;
        }
        streamRef.current = stream;
        const video = videoRef.current;
        if (video) {
          video.srcObject = stream;
          video.setAttribute('playsinline', 'true');
          await video.play();
        }
        setCameraState('active');
        rafRef.current = window.requestAnimationFrame(scanFrame);
      } catch (err) {
        if (active) {
          setCameraState('unavailable');
          setErrorText(
            err instanceof Error
              ? `Camera permission unavailable (${err.message}). Upload a QR image below instead.`
              : 'Camera permission denied. Upload a QR image below instead.'
          );
        }
      }
    };

    void startCamera();

    return () => {
      active = false;
      stopCameraTracks();
    };
  }, [finishWithResult, stopCameraTracks]);

  const handleImageFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setErrorText(null);

    const objectUrl = URL.createObjectURL(file);
    try {
      const img = await new Promise<HTMLImageElement>((resolve, reject) => {
        const el = new Image();
        el.onload = () => resolve(el);
        el.onerror = () => reject(new Error('Unable to decode selected image.'));
        el.src = objectUrl;
      });

      const canvas = canvasRef.current ?? document.createElement('canvas');
      canvas.width = img.naturalWidth || img.width;
      canvas.height = img.naturalHeight || img.height;
      const ctx = canvas.getContext('2d', { willReadFrequently: true });
      if (!ctx) throw new Error('Canvas 2D context unavailable.');
      ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
      const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const jsQR = await loadJsQr();
      const code = jsQR(imageData.data, imageData.width, imageData.height, {
        inversionAttempts: 'attemptBoth',
      });
      if (!code || !code.data) {
        setErrorText('No valid QR code detected in the selected image.');
        return;
      }
      finishWithResult(code.data);
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : 'Failed to scan QR image.');
    } finally {
      URL.revokeObjectURL(objectUrl);
    }
  };

  return (
    <div
      className="fixed inset-0 z-[95] bg-surface/85 backdrop-blur-sm flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label={title}
      onClick={(e) => {
        if (e.target === e.currentTarget) handleClose();
      }}
    >
      <div className="w-full max-w-md bg-surface-container-low border border-outline-variant rounded-xl overflow-hidden shadow-2xl flex flex-col animate-vesper-enter">
        <header className="px-4 py-3 bg-surface-container border-b border-outline-variant flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <ScanLine className="w-5 h-5 text-primary shrink-0" />
            <h2 className="font-headline text-[18px] font-semibold text-on-surface truncate">
              {title}
            </h2>
          </div>
          <button
            type="button"
            onClick={handleClose}
            aria-label="Close QR scanner"
            className="inline-flex items-center justify-center w-8 h-8 rounded-full text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface transition-colors"
          >
            <X className="w-[18px] h-[18px]" />
          </button>
        </header>

        <div className="p-4 flex flex-col gap-3.5">
          <p className="font-body text-[13px] text-on-surface-variant text-pretty">
            {description}
          </p>

          <div className="relative aspect-square w-full max-h-[280px] rounded-lg bg-surface border border-outline-variant overflow-hidden flex items-center justify-center">
            <video
              ref={videoRef}
              muted
              playsInline
              className={`w-full h-full object-cover ${
                cameraState === 'active' ? 'opacity-100' : 'opacity-0 absolute inset-0'
              }`}
            />
            <canvas ref={canvasRef} className="hidden" />

            {cameraState === 'active' && (
              <>
                <div className="pointer-events-none absolute inset-6 border-2 border-primary/80 rounded-lg" />
                <div className="pointer-events-none absolute inset-x-8 top-8 h-0.5 bg-primary shadow-[0_0_8px_rgba(181,137,82,0.85)] animate-vesper-scan" />
              </>
            )}

            {cameraState === 'starting' && (
              <div className="flex flex-col items-center gap-2 text-on-surface-variant p-4 text-center">
                <Loader2 className="w-6 h-6 text-primary animate-spin" />
                <span className="font-label text-[13px]">Requesting camera access…</span>
              </div>
            )}

            {cameraState === 'unavailable' && (
              <div className="flex flex-col items-center gap-2 text-on-surface-variant p-6 text-center">
                <Camera className="w-7 h-7 text-on-surface-variant/70" />
                <span className="font-label text-[13px] text-on-surface">
                  Camera unavailable
                </span>
                <span className="font-body text-[12px] text-on-surface-variant">
                  Use the image upload option below to decode a QR screenshot locally.
                </span>
              </div>
            )}
          </div>

          {errorText && (
            <div className="flex items-start gap-2 p-3 rounded-lg bg-error/10 border border-error/40 text-error">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span className="font-body text-[12px]">{errorText}</span>
            </div>
          )}

          <input
            ref={fileInputRef}
            type="file"
            accept="image/*"
            className="hidden"
            onChange={handleImageFile}
          />

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="flex-1 inline-flex items-center justify-center gap-1.5 py-2.5 px-4 rounded-full bg-surface-container-high border border-outline-variant text-on-surface font-label text-[13px] font-semibold hover:bg-surface-container-highest transition-colors"
            >
              <ImageUp className="w-4 h-4 text-primary" />
              <span>Scan from image</span>
            </button>
            <button
              type="button"
              onClick={handleClose}
              className="py-2.5 px-5 rounded-full bg-surface-container border border-outline-variant text-on-surface-variant font-label text-[13px] font-medium hover:text-on-surface transition-colors"
            >
              Cancel
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
