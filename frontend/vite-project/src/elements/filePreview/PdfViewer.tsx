import { useEffect, useRef, useState } from 'react';
import * as pdfjsLib from 'pdfjs-dist';
import pdfWorkerUrl from 'pdfjs-dist/build/pdf.worker.min.mjs?url';
import styles from './pdfViewer.module.scss';

if (pdfjsLib.GlobalWorkerOptions.workerSrc !== pdfWorkerUrl) {
  pdfjsLib.GlobalWorkerOptions.workerSrc = pdfWorkerUrl;
}

const MIN_SCALE = 0.5;
const MAX_SCALE = 2.5;
const SCALE_STEP = 0.25;
const MAX_CANVAS_DIM = 4096;
const MAX_CANVAS_PIXELS = 4096 * 4096;

export interface PdfViewerProps {
  /** Raw PDF bytes or Blob (a fresh ArrayBuffer copy is passed to the PDF.js worker). */
  data: Uint8Array | Blob;
  title: string;
  onDownload?: () => void;
  compact?: boolean;
}

export default function PdfViewer({
  data,
  title,
  onDownload,
  compact = false,
}: PdfViewerProps) {
  const [pdfDoc, setPdfDoc] = useState<pdfjsLib.PDFDocumentProxy | null>(null);
  const [numPages, setNumPages] = useState(0);
  const [pageNum, setPageNum] = useState(1);
  const [scale, setScale] = useState(1);
  const [loading, setLoading] = useState(true);
  const [rendering, setRendering] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    let cancelled = false;
    let loadingTask: pdfjsLib.PDFDocumentLoadingTask | null = null;

    setLoading(true);
    setError(null);
    setPdfDoc(null);
    setNumPages(0);
    setPageNum(1);
    setScale(1);

    const loadDocument = async () => {
      try {
        const bytes =
          data instanceof Blob
            ? new Uint8Array(await data.arrayBuffer())
            : new Uint8Array(data);
        if (cancelled) return;

        loadingTask = pdfjsLib.getDocument({
          data: bytes,
          useWorkerFetch: false,
          useWasm: false,
          enableXfa: false,
          maxImageSize: MAX_CANVAS_PIXELS,
        });

        const doc = await loadingTask.promise;
        if (cancelled) {
          void loadingTask.destroy().catch(() => {});
          return;
        }
        setPdfDoc(doc);
        setNumPages(doc.numPages);
        setPageNum(1);
      } catch (err) {
        if (cancelled) return;
        console.error('Failed to load PDF document:', err);
        setError('Unable to render this PDF inline. Download the file to view it locally.');
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    };

    void loadDocument();

    return () => {
      cancelled = true;
      if (loadingTask) {
        void loadingTask.destroy().catch(() => {});
      }
    };
  }, [data]);

  useEffect(() => {
    if (!pdfDoc) return;
    let cancelled = false;
    let renderTask: pdfjsLib.RenderTask | null = null;

    setError(null);

    const renderPage = async () => {
      const canvas = canvasRef.current;
      if (!canvas) return;

      setRendering(true);
      try {
        const page = await pdfDoc.getPage(pageNum);
        if (cancelled) return;

        const dpr = Math.min(window.devicePixelRatio || 1, 2);
        const cssViewport = page.getViewport({ scale });

        // Clamp backing store pixel budget to protect against oversized/malicious PDF pages.
        let effectiveScale = scale * dpr;
        let renderViewport = page.getViewport({ scale: effectiveScale });
        const maxDim = Math.max(renderViewport.width, renderViewport.height);
        if (maxDim > MAX_CANVAS_DIM) {
          effectiveScale *= MAX_CANVAS_DIM / maxDim;
          renderViewport = page.getViewport({ scale: effectiveScale });
        }
        const totalPixels = renderViewport.width * renderViewport.height;
        if (totalPixels > MAX_CANVAS_PIXELS) {
          effectiveScale *= Math.sqrt(MAX_CANVAS_PIXELS / totalPixels);
          renderViewport = page.getViewport({ scale: effectiveScale });
        }

        const width = Math.max(1, Math.floor(renderViewport.width));
        const height = Math.max(1, Math.floor(renderViewport.height));
        canvas.width = width;
        canvas.height = height;
        canvas.style.width = `${Math.max(1, Math.round(cssViewport.width))}px`;
        canvas.style.height = `${Math.max(1, Math.round(cssViewport.height))}px`;

        const ctx = canvas.getContext('2d');
        renderTask = page.render({
          canvas,
          canvasContext: ctx ?? undefined,
          viewport: renderViewport,
        });
        await renderTask.promise;
      } catch (err: unknown) {
        if (cancelled) return;
        const name = (err as { name?: string })?.name;
        if (name === 'RenderingCancelledException') return;
        console.error('Failed to render PDF page:', err);
        setError('Unable to render this PDF page. Download the file to view it locally.');
      } finally {
        if (!cancelled) {
          setRendering(false);
        }
      }
    };

    void renderPage();

    return () => {
      cancelled = true;
      if (renderTask) {
        try {
          renderTask.cancel();
        } catch {
          // ignore cancel error if already finished
        }
      }
    };
  }, [pdfDoc, pageNum, scale]);

  const handlePrev = () => setPageNum((p) => Math.max(1, p - 1));
  const handleNext = () => setPageNum((p) => Math.min(numPages, p + 1));
  const handleZoomOut = () =>
    setScale((s) => Math.max(MIN_SCALE, Math.round((s - SCALE_STEP) * 100) / 100));
  const handleZoomIn = () =>
    setScale((s) => Math.min(MAX_SCALE, Math.round((s + SCALE_STEP) * 100) / 100));
  const handleZoomReset = () => setScale(1);

  return (
    <div
      className={`${styles.pdfViewer} ${compact ? styles.compact : ''}`}
      role="region"
      aria-label={`PDF preview: ${title}`}
    >
      <div className={styles.toolbar}>
        <div className={styles.controlGroup}>
          <button
            type="button"
            className={styles.toolBtn}
            onClick={handlePrev}
            disabled={loading || !pdfDoc || pageNum <= 1}
            aria-label="Previous page"
            title="Previous page"
          >
            Prev
          </button>
          <span className={styles.pageReadout} aria-live="polite">
            {numPages > 0
              ? `Page ${pageNum} / ${numPages}`
              : loading
                ? 'Loading…'
                : 'PDF preview unavailable'}
          </span>
          <button
            type="button"
            className={styles.toolBtn}
            onClick={handleNext}
            disabled={loading || !pdfDoc || numPages === 0 || pageNum >= numPages}
            aria-label="Next page"
            title="Next page"
          >
            Next
          </button>
        </div>

        <div className={styles.controlGroup}>
          <button
            type="button"
            className={styles.toolBtn}
            onClick={handleZoomOut}
            disabled={loading || !pdfDoc || scale <= MIN_SCALE}
            aria-label="Zoom out"
            title="Zoom out"
          >
            −
          </button>
          <button
            type="button"
            className={styles.zoomReadout}
            onClick={handleZoomReset}
            disabled={loading || !pdfDoc}
            title="Reset zoom to 100%"
            aria-label={`Zoom ${Math.round(scale * 100)}%, reset to 100%`}
          >
            {Math.round(scale * 100)}%
          </button>
          <button
            type="button"
            className={styles.toolBtn}
            onClick={handleZoomIn}
            disabled={loading || !pdfDoc || scale >= MAX_SCALE}
            aria-label="Zoom in"
            title="Zoom in"
          >
            +
          </button>

          {onDownload && (
            <button
              type="button"
              className={styles.downloadBtn}
              onClick={onDownload}
            >
              Download PDF
            </button>
          )}
        </div>
      </div>

      <div className={styles.canvasViewport}>
        {loading && (
          <div className={styles.statusOverlay} role="status">
            <div className={styles.spinner} aria-hidden="true" />
            <span>Rendering PDF…</span>
          </div>
        )}

        {error && (
          <div className={styles.errorState} role="alert">
            <p>{error}</p>
            {onDownload && (
              <button
                type="button"
                className={styles.downloadBtn}
                onClick={onDownload}
              >
                Download PDF
              </button>
            )}
          </div>
        )}

        <div className={styles.canvasWrap} hidden={Boolean(error)}>
          <canvas
            ref={canvasRef}
            className={`${styles.canvas} ${rendering ? styles.canvasRendering : ''}`}
            aria-label={`${title} — page ${pageNum} of ${numPages || 1}`}
          />
        </div>
      </div>
    </div>
  );
}
