//! Server-side EGFX implementation
//!
//! This module provides complete server-side support for the Graphics Pipeline Extension
//! (MS-RDPEGFX), enabling H.264 AVC420/AVC444 video streaming to RDP clients.
//!
//! # Protocol Compliance
//!
//! This implementation follows MS-RDPEGFX specification requirements:
//!
//! - **Capability Negotiation**: Supports V8, V8.1, V10, V10.1-V10.7
//! - **Surface Management**: Multi-surface support with proper lifecycle
//! - **Frame Flow Control**: Tracks unacknowledged frames per spec
//! - **Codec Support**: AVC420, AVC444, with extensibility for others
//!
//! # Architecture
//!
//! The server follows this message flow:
//!
//! ```text
//! Client                                  Server
//!    |                                       |
//!    |--- CapabilitiesAdvertise ------------>|
//!    |                                       | (negotiate capabilities)
//!    |<----------- CapabilitiesConfirm ------|
//!    |<----------- ResetGraphics ------------|
//!    |<----------- CreateSurface ------------|
//!    |<----------- MapSurfaceToOutput -------|
//!    |                                       |
//!    |  (For each frame:)                    |
//!    |<----------- StartFrame ---------------|
//!    |<----------- WireToSurface1/2 ---------|  (H.264 data)
//!    |<----------- EndFrame -----------------|
//!    |                                       |
//!    |--- FrameAcknowledge ----------------->|  (flow control)
//!    |--- QoeFrameAcknowledge -------------->|  (optional, V10+)
//! ```
//!
//! # Usage
//!
//! ```ignore
//! use ironrdp_egfx::server::{GraphicsPipelineServer, GraphicsPipelineHandler};
//!
//! struct MyHandler;
//!
//! impl GraphicsPipelineHandler for MyHandler {
//!     fn capabilities_advertise(&mut self, caps: &CapabilitiesAdvertisePdu) {
//!         // Client sent capabilities
//!     }
//!
//!     fn on_ready(&mut self, negotiated: &CapabilitySet) {
//!         // Server is ready to send frames
//!     }
//! }
//!
//! let server = GraphicsPipelineServer::new(Box::new(MyHandler));
//! ```

use std::collections::{HashMap, VecDeque};
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::time::Instant;

use ironrdp_core::{Encode, EncodeResult, WriteCursor, decode, impl_as_any};
use ironrdp_dvc::{DvcEncode, DvcMessage, DvcProcessor, DvcServerProcessor};
use ironrdp_graphics::zgfx::{CompressionMode, Compressor, compress_and_wrap_egfx, wrap_uncompressed};
use ironrdp_pdu::gcc::{Monitor, MonitorFlags};
use ironrdp_pdu::geometry::ExclusiveRectangle;
use ironrdp_pdu::{PduResult, decode_err};
use tracing::{debug, trace, warn};

use crate::CHANNEL_NAME;
use crate::pdu::{
    Avc420BitmapStream, Avc420Region, Avc444BitmapStream, CacheImportOfferPdu, CacheImportReplyPdu,
    CapabilitiesAdvertisePdu, CapabilitiesConfirmPdu, CapabilitiesV8Flags, CapabilitiesV10Flags, CapabilitiesV81Flags,
    CapabilitiesV103Flags, CapabilitiesV104Flags, CapabilitiesV107Flags, CapabilitySet, Codec1Type, Codec2Type,
    CreateSurfacePdu, DeleteSurfacePdu, Encoding, EndFramePdu, FrameAcknowledgePdu, GfxPdu, MapSurfaceToOutputPdu,
    MAX_RESET_GRAPHICS_WIDTH_HEIGHT,
    PixelFormat, QoeFrameAcknowledgePdu, ResetGraphicsPdu, StartFramePdu, Timestamp, WireToSurface1Pdu,
    WireToSurface2Pdu, encode_avc420_bitmap_stream,
};

// ============================================================================
// Constants
// ============================================================================

/// Default maximum frames in flight before applying backpressure
const DEFAULT_MAX_FRAMES_IN_FLIGHT: u32 = 3;

/// Special queue depth value indicating client has disabled acknowledgments
const SUSPEND_FRAME_ACK_QUEUE_DEPTH: u32 = 0xFFFFFFFF;

/// Client decode-queue depth (bytes) at which the server starts skipping
/// frames: above ~one 4K frame of pending content mstsc's software decoder
/// is demonstrably behind, and pushing further kills it.
pub const CLIENT_QUEUE_BACKOFF: u32 = 250_000;

/// Encoded bytes of unacknowledged frames at which the server stops sending
/// (while at least one frame is outstanding).
///
/// MS-RDPEGFX 2.2.2.13 reports the client's backlog in bytes and 3.2.5.13
/// asks the server to throttle by it; counting frames alone let a 15 MB
/// ClearCodec repaint weigh as much as a 5 KB cursor update. A single frame
/// always goes out, however large, so nothing can be stuck behind this.
pub const MAX_BYTES_IN_FLIGHT: usize = 2_000_000;

/// How long a reported client queue depth stays evidence about *now*.
///
/// `client_queue_depth` is only ever refreshed by an RDPGFX_FRAME_ACKNOWLEDGE_PDU,
/// and an ack only arrives in response to a frame we sent. So a depth at or above
/// [`CLIENT_QUEUE_BACKOFF`] latches a deadlock: backpressure blocks every send, no
/// send means no ack, and no ack means the value never decays. The session freezes
/// on its last frame forever.
///
/// MS-RDPEGFX 3.2.5.13 says the server SHOULD use `queueDepth` "to determine how
/// far the client is lagging" — a value from an ack seconds ago says nothing about
/// how far it is lagging now, and sending one probe frame is the only way to find
/// out. After this long, with nothing in flight, the sample is ignored and the
/// next frame goes out as the probe. While frames are in flight it stays valid:
/// 3.2.5.13 says the server "MUST expect that RDPGFX_FRAME_ACKNOWLEDGE_PDU
/// messages will continue to be sent", so a fresher sample is on its way.
const CLIENT_QUEUE_DEPTH_STALE_AFTER: Duration = Duration::from_millis(1000);

/// Pre-encoded ZGFX-wrapped bytes for DVC transmission.
///
/// `Encode::encode()` takes `&self`, but ZGFX wrapping is done in `drain_output()`
/// where `&mut self` is available. This type holds the already-wrapped bytes.
struct ZgfxWrappedBytes {
    bytes: Vec<u8>,
    pdu_name: &'static str,
}

impl Encode for ZgfxWrappedBytes {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        dst.write_slice(&self.bytes);
        Ok(())
    }

    fn name(&self) -> &'static str {
        self.pdu_name
    }

    fn size(&self) -> usize {
        self.bytes.len()
    }
}

impl DvcEncode for ZgfxWrappedBytes {}

// ============================================================================
// Surface Management
// ============================================================================

/// Surface state tracked by server
///
/// Per MS-RDPEGFX, the server maintains an "Offscreen Surfaces ADM element"
/// which is a list of surfaces created on the client.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Surface {
    /// Surface identifier (unique per session)
    pub id: u16,
    /// Surface width in pixels
    pub width: u16,
    /// Surface height in pixels
    pub height: u16,
    /// Pixel format
    pub pixel_format: PixelFormat,
    /// Whether this surface is mapped to an output
    pub is_mapped: bool,
    /// Output X origin (if mapped)
    pub output_origin_x: u32,
    /// Output Y origin (if mapped)
    pub output_origin_y: u32,
}

impl Surface {
    fn new(id: u16, width: u16, height: u16, pixel_format: PixelFormat) -> Self {
        Self {
            id,
            width,
            height,
            pixel_format,
            is_mapped: false,
            output_origin_x: 0,
            output_origin_y: 0,
        }
    }
}

/// Multi-surface management
///
/// Implements the "Offscreen Surfaces ADM element" from MS-RDPEGFX.
#[derive(Debug, Default)]
pub struct Surfaces {
    surfaces: HashMap<u16, Surface>,
    next_surface_id: u16,
}

impl Surfaces {
    /// Create a new surface manager
    pub fn new() -> Self {
        Self::default()
    }

    /// Allocate a new surface ID
    pub fn allocate_id(&mut self) -> u16 {
        let id = self.next_surface_id;
        debug_assert!(!self.surfaces.contains_key(&id), "surface ID {id} already in use");
        self.next_surface_id = self.next_surface_id.wrapping_add(1);
        id
    }

    /// Register a surface
    pub fn insert(&mut self, surface: Surface) {
        self.surfaces.insert(surface.id, surface);
    }

    /// Remove a surface
    pub fn remove(&mut self, surface_id: u16) -> Option<Surface> {
        self.surfaces.remove(&surface_id)
    }

    /// Get a surface by ID
    pub fn get(&self, surface_id: u16) -> Option<&Surface> {
        self.surfaces.get(&surface_id)
    }

    /// Get a mutable surface by ID
    pub fn get_mut(&mut self, surface_id: u16) -> Option<&mut Surface> {
        self.surfaces.get_mut(&surface_id)
    }

    /// Check if a surface exists
    pub fn contains(&self, surface_id: u16) -> bool {
        self.surfaces.contains_key(&surface_id)
    }

    /// Get all surface IDs
    pub fn surface_ids(&self) -> impl Iterator<Item = u16> + '_ {
        self.surfaces.keys().copied()
    }

    /// Clear all surfaces
    pub fn clear(&mut self) {
        self.surfaces.clear();
    }

    /// Clear all surfaces AND reset the surface ID allocator to 0.
    ///
    /// Used by the server when the client emits a mid-session
    /// CapsAdvertise (a decoder-recovery sequence): the client has
    /// already cleared its own surface state and expects new surface
    /// IDs to start from 0. Distinct from [`clear`] which preserves the
    /// counter.
    pub fn reset_for_reinit(&mut self) {
        self.surfaces.clear();
        self.next_surface_id = 0;
    }

    /// Number of surfaces
    pub fn len(&self) -> usize {
        self.surfaces.len()
    }

    /// Check if empty
    pub fn is_empty(&self) -> bool {
        self.surfaces.is_empty()
    }
}

// ============================================================================
// Frame Tracking
// ============================================================================

/// Information about a frame awaiting acknowledgment
///
/// Per MS-RDPEGFX, the server maintains an "Unacknowledged Frames ADM element"
/// which tracks frames sent but not yet acknowledged.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct FrameInfo {
    /// Frame identifier
    pub frame_id: u32,
    /// Frame timestamp
    pub timestamp: Timestamp,
    /// When the frame was sent
    pub sent_at: Instant,
    /// Approximate size in bytes
    pub size_bytes: usize,
}

/// Quality of Experience metrics from client
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct QoeMetrics {
    /// Frame ID this relates to
    pub frame_id: u32,
    /// Client timestamp when decode started
    pub timestamp: u32,
    /// Time difference for serial encode (microseconds)
    pub time_diff_se: u16,
    /// Time difference for decode and render (microseconds)
    pub time_diff_dr: u16,
}

// ============================================================================
// QoE Statistics
// ============================================================================

/// Accumulated Quality of Experience statistics.
///
/// Tracks client-reported decode/render timing from [2.2.2.13] QoE Frame
/// Acknowledge PDUs and server-measured round-trip latency from frame
/// acknowledgments. Statistics are accumulated over the lifetime of the
/// EGFX channel.
///
/// Use [`GraphicsPipelineServer::qoe_snapshot()`] to query current values.
///
/// [2.2.2.13]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpegfx/40c1ada9-db39-407b-a760-fca4b3e9cc35
#[derive(Debug)]
struct QoeCollector {
    /// Total QoE reports received from client.
    total_reports: u64,

    /// Most recent client decode+render time (microseconds).
    latest_decode_render_us: u16,

    /// Exponential moving average of decode+render time (microseconds).
    avg_decode_render_us: f32,

    /// Minimum decode+render time observed (microseconds).
    min_decode_render_us: u16,

    /// Maximum decode+render time observed (microseconds).
    max_decode_render_us: u16,

    /// Total round-trip latency samples (frame send to ack receive).
    total_rtt_samples: u64,

    /// Exponential moving average of round-trip latency (milliseconds).
    avg_rtt_ms: f32,

    /// Minimum round-trip latency observed (milliseconds).
    min_rtt_ms: f32,

    /// Maximum round-trip latency observed (milliseconds).
    max_rtt_ms: f32,

    /// Total encoded bytes across all acknowledged frames.
    total_bytes_sent: u64,

    /// Total frames acknowledged (for average frame size calculation).
    total_frames_acked: u64,

    /// Number of times a frame send was blocked by backpressure.
    backpressure_count: u64,
}

/// EMA smoothing factor. Balances responsiveness to recent values against
/// stability. 0.1 means ~10-sample effective window.
const QOE_EMA_ALPHA: f32 = 0.1;

impl QoeCollector {
    fn new() -> Self {
        Self {
            total_reports: 0,
            latest_decode_render_us: 0,
            avg_decode_render_us: 0.0,
            min_decode_render_us: u16::MAX,
            max_decode_render_us: 0,
            total_rtt_samples: 0,
            avg_rtt_ms: 0.0,
            min_rtt_ms: f32::MAX,
            max_rtt_ms: 0.0,
            total_bytes_sent: 0,
            total_frames_acked: 0,
            backpressure_count: 0,
        }
    }

    /// Record a QoE report from the client.
    fn record_qoe(&mut self, metrics: &QoeMetrics) {
        let dr = metrics.time_diff_dr;

        self.latest_decode_render_us = dr;
        self.min_decode_render_us = self.min_decode_render_us.min(dr);
        self.max_decode_render_us = self.max_decode_render_us.max(dr);

        if self.total_reports == 0 {
            self.avg_decode_render_us = f32::from(dr);
        } else {
            self.avg_decode_render_us =
                self.avg_decode_render_us * (1.0 - QOE_EMA_ALPHA) + f32::from(dr) * QOE_EMA_ALPHA;
        }

        self.total_reports += 1;
    }

    /// Record an acknowledged frame's size for bandwidth tracking.
    #[expect(
        clippy::as_conversions,
        reason = "usize to u64 is lossless on all supported platforms (32/64-bit)"
    )]
    fn record_frame_ack(&mut self, size_bytes: usize) {
        self.total_bytes_sent += size_bytes as u64;
        self.total_frames_acked += 1;
    }

    /// Record a backpressure event (frame send blocked by full queue).
    fn record_backpressure(&mut self) {
        self.backpressure_count += 1;
    }

    /// Record a round-trip latency measurement from a frame acknowledgment.
    fn record_rtt(&mut self, rtt: Duration) {
        let rtt_ms = rtt.as_secs_f32() * 1000.0;

        self.min_rtt_ms = self.min_rtt_ms.min(rtt_ms);
        self.max_rtt_ms = self.max_rtt_ms.max(rtt_ms);

        if self.total_rtt_samples == 0 {
            self.avg_rtt_ms = rtt_ms;
        } else {
            self.avg_rtt_ms = self.avg_rtt_ms * (1.0 - QOE_EMA_ALPHA) + rtt_ms * QOE_EMA_ALPHA;
        }

        self.total_rtt_samples += 1;
    }

    /// Produce a point-in-time snapshot of accumulated statistics.
    fn snapshot(&self) -> QoeSnapshot {
        QoeSnapshot {
            total_qoe_reports: self.total_reports,
            latest_decode_render_us: self.latest_decode_render_us,
            avg_decode_render_us: self.avg_decode_render_us,
            min_decode_render_us: if self.total_reports == 0 {
                0
            } else {
                self.min_decode_render_us
            },
            max_decode_render_us: self.max_decode_render_us,
            total_rtt_samples: self.total_rtt_samples,
            avg_rtt_ms: self.avg_rtt_ms,
            min_rtt_ms: if self.total_rtt_samples == 0 {
                0.0
            } else {
                self.min_rtt_ms
            },
            max_rtt_ms: self.max_rtt_ms,
            total_bytes_sent: self.total_bytes_sent,
            avg_frame_size_bytes: if self.total_frames_acked == 0 {
                0
            } else {
                self.total_bytes_sent / self.total_frames_acked
            },
            backpressure_count: self.backpressure_count,
        }
    }

    /// Reset all accumulated statistics.
    fn clear(&mut self) {
        *self = Self::new();
    }
}

impl Default for QoeCollector {
    fn default() -> Self {
        Self::new()
    }
}

/// Point-in-time snapshot of QoE statistics.
///
/// Returned by [`GraphicsPipelineServer::qoe_snapshot()`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct QoeSnapshot {
    /// Total QoE reports received from client.
    pub total_qoe_reports: u64,

    /// Most recent client decode+render time (microseconds).
    pub latest_decode_render_us: u16,

    /// Exponential moving average of decode+render time (microseconds).
    pub avg_decode_render_us: f32,

    /// Minimum decode+render time observed (microseconds).
    pub min_decode_render_us: u16,

    /// Maximum decode+render time observed (microseconds).
    pub max_decode_render_us: u16,

    /// Total round-trip latency samples.
    pub total_rtt_samples: u64,

    /// Exponential moving average of round-trip latency (milliseconds).
    pub avg_rtt_ms: f32,

    /// Minimum round-trip latency observed (milliseconds).
    pub min_rtt_ms: f32,

    /// Maximum round-trip latency observed (milliseconds).
    pub max_rtt_ms: f32,

    /// Total encoded bytes across all acknowledged frames.
    pub total_bytes_sent: u64,

    /// Average frame size in bytes (total_bytes_sent / frames acknowledged).
    pub avg_frame_size_bytes: u64,

    /// Number of times a frame send was blocked by backpressure.
    ///
    /// High values indicate the client cannot keep up with the server's
    /// frame rate. Useful for adaptive encoding decisions and thin client
    /// detection.
    pub backpressure_count: u64,
}

// ============================================================================
// Frame Tracking
// ============================================================================

/// Frame tracking for flow control
///
/// Implements the "Unacknowledged Frames ADM element" from MS-RDPEGFX.
#[derive(Debug)]
pub struct FrameTracker {
    /// Frames sent but not yet acknowledged
    unacknowledged: HashMap<u32, FrameInfo>,
    /// Last reported client queue depth
    client_queue_depth: u32,
    /// When `client_queue_depth` was last refreshed by an ack. `None` until the
    /// first ack arrives. Past [`CLIENT_QUEUE_DEPTH_STALE_AFTER`] the sample no
    /// longer gates sending — see that constant for why it must expire.
    client_queue_depth_at: Option<Instant>,
    /// Whether client has suspended acknowledgments
    ack_suspended: bool,
    /// Next frame ID to assign
    next_frame_id: u32,
    /// Maximum frames in flight before backpressure
    max_in_flight: u32,
    /// Total frames sent
    total_sent: u64,
    /// Total frames acknowledged
    total_acked: u64,
    /// When the last FrameAcknowledge arrived. The stale-ack watchdog must
    /// condemn a carrier only when the client confirmed NOTHING since that
    /// carrier shipped — a slow-but-alive client (acks every 6-10 s) would
    /// otherwise earn a full repaint + IDR per horizon.
    last_ack_at: Option<Instant>,
    /// Frames retired by the stale-ack recovery. Their late acknowledgments
    /// are expected, not a protocol violation — keep them quiet.
    retired: Vec<u32>,
    /// Tracks last-emitted backpressure state for edge-triggered transition
    /// logging. Without this, callers either log nothing (and the failure is
    /// invisible) or log every call (and the log floods at 30+/sec). Edge
    /// triggering gives one line on engage, one line on release.
    last_backpressure_state: bool,
    /// Tracks last-emitted ack_suspended state for the same reason.
    last_ack_suspended_state: bool,
    /// The first frame ID sent after the client resumed acknowledgements.
    /// Frames before it were sent while they were suspended and are not
    /// tracked, so an acknowledgement for one of them has nothing to match —
    /// that is expected, not a protocol violation. Cleared once a tracked
    /// frame is acknowledged.
    untracked_before: Option<u32>,
}

impl Default for FrameTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameTracker {
    /// Create a new frame tracker
    pub fn new() -> Self {
        Self {
            unacknowledged: HashMap::new(),
            client_queue_depth: 0,
            client_queue_depth_at: None,
            ack_suspended: false,
            next_frame_id: 0,
            max_in_flight: DEFAULT_MAX_FRAMES_IN_FLIGHT,
            total_sent: 0,
            total_acked: 0,
            last_ack_at: None,
            retired: Vec::new(),
            last_backpressure_state: false,
            last_ack_suspended_state: false,
            untracked_before: None,
        }
    }

    /// Emit edge-triggered diagnostic logs when backpressure or ack_suspended
    /// state changes. Called from begin_frame / acknowledge. Single source of
    /// truth so callers don't need to remember to log.
    ///
    /// MS-RDPEGFX § 2.2.4.3 RDPGFX_FRAME_ACKNOWLEDGE_PDU defines queue_depth=0xFFFFFFFF
    /// as SUSPEND_FRAME_ACKNOWLEDGEMENT. We surface that distinct state separately
    /// so operators can tell "we're saturated" from "client said stop ack'ing."
    fn emit_state_transitions(&mut self) {
        let in_flight = self.in_flight();
        let now_backpressure = self.should_backpressure();
        if now_backpressure != self.last_backpressure_state {
            if now_backpressure {
                debug!(
                    in_flight,
                    max_in_flight = self.max_in_flight,
                    ack_suspended = self.ack_suspended,
                    client_queue_depth = self.client_queue_depth,
                    "EGFX backpressure ENGAGED, encoder must wait for FrameAcknowledge"
                );
            } else {
                debug!(
                    in_flight,
                    max_in_flight = self.max_in_flight,
                    "EGFX backpressure RELEASED, encoder may proceed"
                );
            }
            self.last_backpressure_state = now_backpressure;
        }
        if self.ack_suspended != self.last_ack_suspended_state {
            if self.ack_suspended {
                debug!(
                    in_flight,
                    "EGFX ack_suspended ENGAGED, client requested no FrameAcknowledge (queue_depth=0xFFFFFFFF per MS-RDPEGFX 2.2.4.3)"
                );
            } else {
                debug!(
                    in_flight,
                    client_queue_depth = self.client_queue_depth,
                    "EGFX ack_suspended RELEASED"
                );
            }
            self.last_ack_suspended_state = self.ack_suspended;
        }
    }

    /// Set maximum frames in flight
    pub fn set_max_in_flight(&mut self, max: u32) {
        self.max_in_flight = max;
    }

    /// Allocate a new frame ID and track it
    pub fn begin_frame(&mut self, timestamp: Timestamp) -> u32 {
        let frame_id = self.next_frame_id;
        self.next_frame_id = self.next_frame_id.wrapping_add(1);

        // MS-RDPEGFX 3.2.5.13: while acknowledgements are suspended the server
        // MUST NOT wait on unacknowledged frames, so none are tracked — the
        // list would otherwise grow for as long as the suspension lasts.
        if !self.ack_suspended {
            self.unacknowledged.insert(
                frame_id,
                FrameInfo {
                    frame_id,
                    timestamp,
                    sent_at: Instant::now(),
                    size_bytes: 0,
                },
            );
        }

        self.total_sent += 1;
        // Edge-trigger after insert so a frame that pushes us to max_in_flight
        // logs the transition.
        self.emit_state_transitions();
        frame_id
    }

    /// Encoded bytes of the frames not yet acknowledged.
    pub fn bytes_in_flight(&self) -> usize {
        self.unacknowledged.values().map(|info| info.size_bytes).sum()
    }

    /// Update frame size after encoding
    pub fn set_frame_size(&mut self, frame_id: u32, size_bytes: usize) {
        if let Some(info) = self.unacknowledged.get_mut(&frame_id) {
            info.size_bytes = size_bytes;
        }
    }

    /// Handle frame acknowledgment from client
    pub fn acknowledge(&mut self, frame_id: u32, queue_depth: u32) -> Option<FrameInfo> {
        let info = self.unacknowledged.remove(&frame_id);

        if queue_depth == SUSPEND_FRAME_ACK_QUEUE_DEPTH {
            // MS-RDPEGFX 3.2.5.13: "the server MUST clear the Unacknowledged
            // Frames ADM element and MUST NOT expect any further
            // RDPGFX_FRAME_ACKNOWLEDGE_PDU messages from the client".
            self.unacknowledged.clear();
            self.ack_suspended = true;
            self.client_queue_depth = 0;
            self.untracked_before = None;
        } else {
            if self.ack_suspended {
                // Resumed. Everything sent until now went untracked.
                self.untracked_before = Some(self.next_frame_id);
            }
            self.ack_suspended = false;
            self.client_queue_depth = queue_depth;
        }
        self.client_queue_depth_at = Some(Instant::now());

        if info.is_some() {
            self.total_acked += 1;
            self.untracked_before = None;
            self.last_ack_at = Some(Instant::now());
        }
        // Edge-trigger after remove so an ack that releases backpressure logs.
        self.emit_state_transitions();
        info
    }

    /// Number of frames in flight
    #[expect(
        clippy::cast_possible_truncation,
        clippy::as_conversions,
        reason = "frame count will never exceed u32::MAX"
    )]
    pub fn in_flight(&self) -> u32 {
        self.unacknowledged.len() as u32
    }

    /// Check if backpressure should be applied
    pub fn should_backpressure(&self) -> bool {
        // The client's reported decode-queue depth (MS-RDPEGFX 2.2.2.13,
        // bytes of pending compressed content) is the decoder falling
        // behind: mstsc's software H.264 decode of dual-stream 4:4:4 is the
        // bottleneck on a busy desktop, and an unchecked 20+ fps of
        // all-intra IDR frames runs the queue away until the decoder gives
        // up (the terminal mid-session CapsAdvertise). Skip frames until it
        // drains — the backpressure path repaints fully afterwards.
        //
        // Only while the sample is fresh: the depth is refreshed by acks alone,
        // and acks only answer frames, so an expired high reading would block
        // sending forever with nothing left to lift it. See
        // CLIENT_QUEUE_DEPTH_STALE_AFTER.
        if self.client_queue_depth >= CLIENT_QUEUE_BACKOFF && !self.queue_depth_is_stale() {
            return true;
        }
        if self.ack_suspended {
            return false;
        }
        self.in_flight() >= self.max_in_flight
            || (self.in_flight() > 0 && self.bytes_in_flight() >= MAX_BYTES_IN_FLIGHT)
    }

    /// Whether the last reported queue depth is too old to gate sending.
    ///
    /// No ack yet (`None`) counts as stale: at session start there is nothing to
    /// throttle against, and the in-flight count already bounds the first burst.
    fn queue_depth_is_stale(&self) -> bool {
        self.client_queue_depth_at.is_none_or(|at| {
            self.unacknowledged.is_empty() && at.elapsed() >= CLIENT_QUEUE_DEPTH_STALE_AFTER
        })
    }

    /// Get client queue depth
    pub fn client_queue_depth(&self) -> u32 {
        self.client_queue_depth
    }

    /// Client decode-queue depth in bytes, but only while the reading is recent
    /// enough to describe the present ([`CLIENT_QUEUE_DEPTH_STALE_AFTER`]).
    ///
    /// `None` means "no usable measurement" — no ack has arrived yet, the client
    /// suspended acknowledgements (MS-RDPEGFX 3.2.5.13: the server MUST NOT then
    /// wait on unacknowledged frames), or the last sample has expired.
    /// `Some(0)` is QUEUE_DEPTH_UNAVAILABLE (MS-RDPEGFX 2.2.2.13): "no
    /// information is available" — not an empty queue.
    pub fn fresh_client_queue_depth(&self) -> Option<u32> {
        if self.ack_suspended || self.queue_depth_is_stale() {
            return None;
        }
        Some(self.client_queue_depth)
    }

    /// Check if acknowledgments are suspended
    pub fn is_ack_suspended(&self) -> bool {
        self.ack_suspended
    }

    /// Whether `frame_id` was sent while acknowledgements were suspended, and
    /// so was never tracked: an acknowledgement for it has nothing to match.
    pub fn was_untracked(&self, frame_id: u32) -> bool {
        self.untracked_before.is_some_and(|first_tracked| {
            // Frame IDs wrap, so "before" is a wrapping distance.
            let distance = first_tracked.wrapping_sub(frame_id);
            distance != 0 && distance < u32::MAX / 2
        })
    }

    /// Get total frames sent
    pub fn total_sent(&self) -> u64 {
        self.total_sent
    }

    /// Get total frames acknowledged
    pub fn total_acked(&self) -> u64 {
        self.total_acked
    }

    /// Whether `frame_id` is still awaiting its acknowledgment.
    ///
    /// Per MS-RDPEGFX 3.2.5.13 an ack removes exactly the frame id it
    /// names — confirmations are per-frame, not cumulative — so "did the
    /// client render frame N" is answered by N's own removal, never by a
    /// later frame's ack.
    pub fn is_unacked(&self, frame_id: u32) -> bool {
        self.unacknowledged.contains_key(&frame_id)
    }

    /// Whether the client has suspended acknowledgments
    /// (queue_depth 0xFFFFFFFF, MS-RDPEGFX 2.2.4.3).
    pub fn acks_suspended(&self) -> bool {
        self.ack_suspended
    }

    /// Age of the oldest frame still awaiting an acknowledgment — the
    /// watchdog signal for "the client stopped confirming frames". `None`
    /// when every sent frame has been acked (or acks are suspended, where
    /// nothing is tracked by design).
    pub fn oldest_unacked_age(&self) -> Option<Duration> {
        self.unacknowledged
            .values()
            .map(|info| info.sent_at.elapsed())
            .max()
    }

    /// Age of ONE frame still awaiting its acknowledgment. Debt retirement
    /// must judge the carrier by its own age — condemning every later
    /// carrier because some other frame was never confirmed turns one
    /// dropped frame into a storm of full repaints.
    pub fn frame_age(&self, frame_id: u32) -> Option<Duration> {
        self.unacknowledged
            .get(&frame_id)
            .map(|info| info.sent_at.elapsed())
    }

    /// Retire every frame at least `min_age` old from the unacknowledged
    /// set. The recovery path for a client that stopped confirming: those
    /// frames will never be acked, and leaving them in place pins
    /// backpressure on forever — the full lossless repaint that follows
    /// supersedes their content anyway. Returns how many were retired.
    pub fn expire_older_than(&mut self, min_age: Duration) -> usize {
        let before = self.unacknowledged.len();
        let stale: Vec<u32> = self
            .unacknowledged
            .iter()
            .filter(|(_, info)| info.sent_at.elapsed() >= min_age)
            .map(|(id, _)| *id)
            .collect();
        for id in &stale {
            self.unacknowledged.remove(id);
        }
        self.retired.extend(stale);
        // Bounded: only recent retirements can still receive a late ack.
        if self.retired.len() > 256 {
            let drop = self.retired.len() - 256;
            self.retired.drain(0..drop);
        }
        before - self.unacknowledged.len()
    }

    /// Retire stale frames ONLY when the window is actually full — orphaned
    /// frames (a client that discarded a partial and acked everything else)
    /// otherwise leak in-flight slots until backpressure freezes the picture
    /// with no carrier to trip the watchdog.
    pub fn expire_if_window_full(&mut self, min_age: Duration) -> usize {
        let full = self.in_flight() >= self.max_in_flight;
        let stale = self.oldest_unacked_age().is_some_and(|age| age >= min_age);
        if full && stale {
            self.expire_older_than(min_age)
        } else {
            0
        }
    }

    /// Whether the client sent NO acknowledgment since `frame_id` shipped —
    /// the difference between a lost carrier and a slow-but-alive client.
    pub fn no_ack_since(&self, frame_id: u32) -> bool {
        match (self.unacknowledged.get(&frame_id), self.last_ack_at) {
            (Some(info), Some(last_ack)) => last_ack < info.sent_at,
            (Some(_), None) => true,
            (None, _) => false, // not tracked — nothing to wait for
        }
    }

    /// Consume a retired frame id: its late acknowledgment is expected and
    /// must not be reported as a protocol violation.
    pub fn take_retired(&mut self, frame_id: u32) -> bool {
        if let Some(pos) = self.retired.iter().position(|id| *id == frame_id) {
            self.retired.remove(pos);
            true
        } else {
            false
        }
    }

    /// Forget frame bookkeeping WITHOUT touching the acknowledgment mode.
    /// A mid-session resize deletes every surface, so no outstanding frame
    /// can be acked anymore — but the client's SUSPEND choice
    /// (MS-RDPEGFX 3.2.5.13) outlives the resize. Resetting `ack_suspended`
    /// here made the server track frames a suspended client will never
    /// confirm, pinning backpressure on after `max_in_flight` frames.
    ///
    /// The queue-depth sample is cleared too: the client's decoder is reset
    /// by the same resize, and a fresh-but-high reading from before it held
    /// the first post-resize frame for up to CLIENT_QUEUE_DEPTH_STALE_AFTER.
    pub fn forget_frames(&mut self) {
        self.unacknowledged.clear();
        self.untracked_before = None;
        self.client_queue_depth = 0;
        self.client_queue_depth_at = None;
    }

    /// Clear all tracking state
    pub fn clear(&mut self) {
        self.unacknowledged.clear();
        self.client_queue_depth = 0;
        self.client_queue_depth_at = None;
        self.ack_suspended = false;
        self.untracked_before = None;
        self.last_ack_at = None;
        self.retired.clear();
    }
}

// ============================================================================
// Capability Negotiation
// ============================================================================

/// Codec capabilities determined from negotiation
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct CodecCapabilities {
    /// AVC420 (H.264 4:2:0) is available
    pub avc420: bool,
    /// AVC444 (H.264 4:4:4) is available
    pub avc444: bool,

    /// AVC444v2 layout (cap version >= 10.1, MS-RDPEGFX 1.7) is available.
    pub avc444v2: bool,
    /// Small cache mode
    pub small_cache: bool,
    /// Thin client mode
    pub thin_client: bool,
}

impl CodecCapabilities {
    /// Extract codec capabilities from a capability set
    fn from_capability_set(cap: &CapabilitySet) -> Self {
        match cap {
            CapabilitySet::V8 { flags } => Self {
                avc420: false,
                avc444: false,
                avc444v2: false,
                small_cache: flags.contains(CapabilitiesV8Flags::SMALL_CACHE),
                thin_client: flags.contains(CapabilitiesV8Flags::THIN_CLIENT),
            },
            CapabilitySet::V8_1 { flags } => Self {
                avc420: flags.contains(CapabilitiesV81Flags::AVC420_ENABLED),
                avc444: false,
                avc444v2: false,
                small_cache: flags.contains(CapabilitiesV81Flags::SMALL_CACHE),
                thin_client: flags.contains(CapabilitiesV81Flags::THIN_CLIENT),
            },
            CapabilitySet::V10 { flags } => Self {
                avc420: !flags.contains(CapabilitiesV10Flags::AVC_DISABLED),
                avc444: !flags.contains(CapabilitiesV10Flags::AVC_DISABLED),
                avc444v2: false,
                small_cache: flags.contains(CapabilitiesV10Flags::SMALL_CACHE),
                thin_client: false,
            },
            // MS-RDPEGFX 1.7: "Usage of the MPEG-4 AVC/H.264 Codec in
            // YUV444v2 mode is implied by the RDPGFX_CAPSET_VERSION101
            // structure" — and inherited by every later version. Reading it
            // as a 10.6+ feature skipped the layout for clients that
            // advertise 10.1–10.5 and support it.
            CapabilitySet::V10_2 { flags } => Self {
                avc420: !flags.contains(CapabilitiesV10Flags::AVC_DISABLED),
                avc444: !flags.contains(CapabilitiesV10Flags::AVC_DISABLED),
                avc444v2: !flags.contains(CapabilitiesV10Flags::AVC_DISABLED),
                small_cache: flags.contains(CapabilitiesV10Flags::SMALL_CACHE),
                thin_client: false,
            },
            CapabilitySet::V10_1 => Self {
                avc420: true,
                avc444: true,
                avc444v2: true,
                small_cache: false,
                thin_client: false,
            },
            CapabilitySet::V10_3 { flags } => Self {
                // V10.3 lacks SMALL_CACHE flag
                avc420: !flags.contains(CapabilitiesV103Flags::AVC_DISABLED),
                avc444: !flags.contains(CapabilitiesV103Flags::AVC_DISABLED),
                avc444v2: !flags.contains(CapabilitiesV103Flags::AVC_DISABLED),
                small_cache: false,
                thin_client: flags.contains(CapabilitiesV103Flags::AVC_THIN_CLIENT),
            },
            CapabilitySet::V10_4 { flags }
            | CapabilitySet::V10_5 { flags } => Self {
                avc420: !flags.contains(CapabilitiesV104Flags::AVC_DISABLED),
                avc444: !flags.contains(CapabilitiesV104Flags::AVC_DISABLED),
                avc444v2: !flags.contains(CapabilitiesV104Flags::AVC_DISABLED),
                small_cache: flags.contains(CapabilitiesV104Flags::SMALL_CACHE),
                thin_client: flags.contains(CapabilitiesV104Flags::AVC_THIN_CLIENT),
            },
            // 10.6+ understands the AVC444v2 layout.
            CapabilitySet::V10_6 { flags }
            | CapabilitySet::V10_6Err { flags } => Self {
                avc420: !flags.contains(CapabilitiesV104Flags::AVC_DISABLED),
                avc444: !flags.contains(CapabilitiesV104Flags::AVC_DISABLED),
                avc444v2: true,
                small_cache: flags.contains(CapabilitiesV104Flags::SMALL_CACHE),
                thin_client: flags.contains(CapabilitiesV104Flags::AVC_THIN_CLIENT),
            },
            CapabilitySet::V10_7 { flags } => Self {
                avc420: !flags.contains(CapabilitiesV107Flags::AVC_DISABLED),
                avc444: !flags.contains(CapabilitiesV107Flags::AVC_DISABLED),
                avc444v2: true,
                small_cache: flags.contains(CapabilitiesV107Flags::SMALL_CACHE),
                thin_client: flags.contains(CapabilitiesV107Flags::AVC_THIN_CLIENT),
            },
        }
    }
}

/// Priority order for capability negotiation (highest to lowest)
fn capability_priority(cap: &CapabilitySet) -> u32 {
    match cap {
        CapabilitySet::V10_7 { .. } => 12,
        CapabilitySet::V10_6Err { .. } => 11,
        CapabilitySet::V10_6 { .. } => 10,
        CapabilitySet::V10_5 { .. } => 9,
        CapabilitySet::V10_4 { .. } => 8,
        CapabilitySet::V10_3 { .. } => 7,
        CapabilitySet::V10_2 { .. } => 6,
        CapabilitySet::V10_1 => 5,
        CapabilitySet::V10 { .. } => 4,
        CapabilitySet::V8_1 { .. } => 3,
        CapabilitySet::V8 { .. } => 2,
    }
}

/// Negotiate the best capability set between client and server
fn negotiate_capabilities(client_caps: &[CapabilitySet], server_caps: &[CapabilitySet]) -> Option<CapabilitySet> {
    let mut server_sorted: Vec<_> = server_caps.iter().collect();
    server_sorted.sort_by_key(|cap| core::cmp::Reverse(capability_priority(cap)));

    for server_cap in server_sorted {
        for client_cap in client_caps {
            if core::mem::discriminant(client_cap) == core::mem::discriminant(server_cap) {
                return Some(sanitize_capabilities_for_confirm(intersect_flags(
                    client_cap, server_cap,
                )));
            }
        }
    }

    None
}

/// Intersect positive flags while preserving the client AVC decoder constraint.
fn intersect_flags(client: &CapabilitySet, server: &CapabilitySet) -> CapabilitySet {
    match (client, server) {
        (CapabilitySet::V8 { flags: cf }, CapabilitySet::V8 { flags: sf }) => CapabilitySet::V8 { flags: *cf & *sf },
        (CapabilitySet::V8_1 { flags: cf }, CapabilitySet::V8_1 { flags: sf }) => {
            CapabilitySet::V8_1 { flags: *cf & *sf }
        }
        (CapabilitySet::V10 { flags: cf }, CapabilitySet::V10 { flags: sf }) => CapabilitySet::V10 {
            flags: (*cf & *sf) | (*cf & CapabilitiesV10Flags::AVC_DISABLED),
        },
        (CapabilitySet::V10_2 { flags: cf }, CapabilitySet::V10_2 { flags: sf }) => CapabilitySet::V10_2 {
            flags: (*cf & *sf) | (*cf & CapabilitiesV10Flags::AVC_DISABLED),
        },
        (CapabilitySet::V10_3 { flags: cf }, CapabilitySet::V10_3 { flags: sf }) => CapabilitySet::V10_3 {
            flags: (*cf & *sf) | (*cf & CapabilitiesV103Flags::AVC_DISABLED),
        },
        (CapabilitySet::V10_4 { flags: cf }, CapabilitySet::V10_4 { flags: sf }) => CapabilitySet::V10_4 {
            flags: (*cf & *sf) | (*cf & CapabilitiesV104Flags::AVC_DISABLED),
        },
        (CapabilitySet::V10_5 { flags: cf }, CapabilitySet::V10_5 { flags: sf }) => CapabilitySet::V10_5 {
            flags: (*cf & *sf) | (*cf & CapabilitiesV104Flags::AVC_DISABLED),
        },
        (CapabilitySet::V10_6 { flags: cf }, CapabilitySet::V10_6 { flags: sf }) => CapabilitySet::V10_6 {
            flags: (*cf & *sf) | (*cf & CapabilitiesV104Flags::AVC_DISABLED),
        },
        (CapabilitySet::V10_6Err { flags: cf }, CapabilitySet::V10_6Err { flags: sf }) => CapabilitySet::V10_6Err {
            flags: (*cf & *sf) | (*cf & CapabilitiesV104Flags::AVC_DISABLED),
        },
        (CapabilitySet::V10_7 { flags: cf }, CapabilitySet::V10_7 { flags: sf }) => CapabilitySet::V10_7 {
            flags: (*cf & *sf) | (*cf & CapabilitiesV107Flags::AVC_DISABLED),
        },
        // V10_1 has no flags; mismatched variants return server as-is.
        _ => server.clone(),
    }
}

/// Ensure a capabilities confirm never combines incompatible AVC flags.
fn sanitize_capabilities_for_confirm(mut capabilities: CapabilitySet) -> CapabilitySet {
    match &mut capabilities {
        CapabilitySet::V10_3 { flags } => {
            if flags.contains(CapabilitiesV103Flags::AVC_DISABLED) {
                flags.remove(CapabilitiesV103Flags::AVC_THIN_CLIENT);
            }
        }
        CapabilitySet::V10_4 { flags }
        | CapabilitySet::V10_5 { flags }
        | CapabilitySet::V10_6 { flags }
        | CapabilitySet::V10_6Err { flags } => {
            if flags.contains(CapabilitiesV104Flags::AVC_DISABLED) {
                flags.remove(CapabilitiesV104Flags::AVC_THIN_CLIENT);
            }
        }
        CapabilitySet::V10_7 { flags } => {
            if flags.contains(CapabilitiesV107Flags::AVC_DISABLED) {
                flags.remove(CapabilitiesV107Flags::AVC_THIN_CLIENT);
            }
        }
        _ => {}
    }

    capabilities
}

// ============================================================================
// Handler Trait
// ============================================================================

/// Handler trait for server-side EGFX events
///
/// Implement this trait to receive callbacks when the EGFX channel state changes
/// or when client messages are received.
pub trait GraphicsPipelineHandler: Send {
    /// Called when the client advertises its capabilities
    ///
    /// This is informational - the server will automatically negotiate
    /// based on [`preferred_capabilities()`](Self::preferred_capabilities).
    fn capabilities_advertise(&mut self, pdu: &CapabilitiesAdvertisePdu);

    /// Called when the EGFX channel is ready to send frames
    ///
    /// At this point, capability negotiation is complete.
    /// The handler should create surfaces and start sending frames.
    fn on_ready(&mut self, negotiated: &CapabilitySet);

    /// Called when a frame has been acknowledged by the client
    ///
    /// `total_frames_decoded` is the client's running decoded-frame count
    /// (MS-RDPEGFX 2.2.2.13), for decode-backlog flow control.
    fn on_frame_ack(&mut self, frame_id: u32, queue_depth: u32, total_frames_decoded: u32) {
        let _ = frame_id;
        let _ = queue_depth;
        let _ = total_frames_decoded;
    }

    /// Called when QoE metrics are received from client (V10+)
    fn on_qoe_metrics(&mut self, _metrics: QoeMetrics) {}

    /// Called when a surface is created
    fn on_surface_created(&mut self, _surface: &Surface) {}

    /// Called when a surface is deleted
    fn on_surface_deleted(&mut self, _surface_id: u16) {}

    /// Called when the EGFX channel is closed
    fn on_close(&mut self) {}

    /// Returns the server's preferred capabilities
    ///
    /// Override this to customize codec support. The default declares every
    /// capability version this build can interpret, in priority order, with
    /// H.264 enabled from V8.1 up (V10 and later enable AVC by the absence
    /// of `AVC_DISABLED`). Declaring the complete ladder matters because
    /// negotiation matches exact versions: a client advertising only a
    /// mid-tier version (Windows App builds do) would otherwise fail to
    /// negotiate any V10-level set and lose H.264 or the channel entirely.
    fn preferred_capabilities(&self) -> Vec<CapabilitySet> {
        vec![
            CapabilitySet::V10_7 {
                flags: CapabilitiesV107Flags::SMALL_CACHE,
            },
            CapabilitySet::V10_6Err {
                flags: CapabilitiesV104Flags::SMALL_CACHE,
            },
            CapabilitySet::V10_6 {
                flags: CapabilitiesV104Flags::SMALL_CACHE,
            },
            CapabilitySet::V10_5 {
                flags: CapabilitiesV104Flags::SMALL_CACHE,
            },
            CapabilitySet::V10_4 {
                flags: CapabilitiesV104Flags::SMALL_CACHE,
            },
            CapabilitySet::V10_3 {
                // V10.3 defines no SMALL_CACHE flag; empty means AVC enabled.
                flags: CapabilitiesV103Flags::empty(),
            },
            CapabilitySet::V10_2 {
                flags: CapabilitiesV10Flags::SMALL_CACHE,
            },
            CapabilitySet::V10_1,
            CapabilitySet::V10 {
                flags: CapabilitiesV10Flags::SMALL_CACHE,
            },
            CapabilitySet::V8_1 {
                flags: CapabilitiesV81Flags::AVC420_ENABLED | CapabilitiesV81Flags::SMALL_CACHE,
            },
            CapabilitySet::V8 {
                flags: CapabilitiesV8Flags::SMALL_CACHE,
            },
        ]
    }

    /// Returns the maximum frames in flight before backpressure
    fn max_frames_in_flight(&self) -> u32 {
        DEFAULT_MAX_FRAMES_IN_FLIGHT
    }

    /// Called when client offers to import cached bitmaps
    ///
    /// Return the list of cache slot IDs to accept.
    /// Default rejects all (returns empty).
    fn on_cache_import_offer(&mut self, _offer: &CacheImportOfferPdu) -> Vec<u16> {
        vec![]
    }
}

// ============================================================================
// Server State Machine
// ============================================================================

/// Server state machine states
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerState {
    /// Waiting for client CapabilitiesAdvertise
    WaitingForCapabilities,
    /// Channel is ready, can send frames
    Ready,
    /// Performing a resize operation
    Resizing,
    /// Channel has been closed
    Closed,
}

// ============================================================================
// Graphics Pipeline Server
// ============================================================================

/// Source of [`GraphicsPipelineServer::generation`] values, shared by every
/// pipeline in the process so that no two generations are ever equal.
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

fn next_generation() -> u64 {
    NEXT_GENERATION.fetch_add(1, Ordering::Relaxed)
}

/// Server for the Graphics Pipeline Virtual Channel (EGFX)
///
/// This server handles capability negotiation, surface management,
/// and H.264 frame transmission to RDP clients per MS-RDPEGFX specification.
pub struct GraphicsPipelineServer {
    handler: Box<dyn GraphicsPipelineHandler>,

    state: ServerState,
    negotiated_caps: Option<CapabilitySet>,
    codec_caps: CodecCapabilities,

    surfaces: Surfaces,
    frames: FrameTracker,
    qoe: QoeCollector,

    output_width: u16,
    output_height: u16,
    /// MS-RDPEGFX requires ResetGraphics before any CreateSurface
    reset_graphics_sent: bool,
    output_queue: VecDeque<GfxPdu>,

    /// Stored from DvcProcessor::start() for proactive frame encoding
    channel_id: Option<u32>,

    /// See [`Self::generation`].
    generation: u64,

    /// The channel is to be closed: the client advertised no capability set
    /// this server supports (MS-RDPEGFX 3.2.5.19).
    close_requested: bool,

    /// ZGFX compressor state (history buffer shared across frames)
    zgfx_compressor: Compressor,
    /// Whether to compress EGFX output with ZGFX
    compression_mode: CompressionMode,
}

/// Payload for a single tile within a mixed-codec frame.
///
/// Each variant corresponds to a different EGFX codec. Used with
/// [`GraphicsPipelineServer::send_mixed_frame()`] to pack multiple codec
/// types into a single `StartFrame`/`EndFrame` pair.
///
/// Marked `#[non_exhaustive]` so future EGFX codec additions (for example,
/// Avc444 or hardware-accelerated paths) can land without a SemVer break
/// for downstream consumers that pattern-match on this enum.
#[non_exhaustive]
pub enum MixedTilePayload {
    /// Lossless ClearCodec tile (text, UI elements, icons).
    /// `bitmap_data` is a pre-encoded ClearCodec bitmap stream.
    /// `destination` uses `ExclusiveRectangle` to match the spec-defined
    /// `WireToSurface1Pdu.destination_rectangle` field type (MS-RDPEGFX
    /// 2.2.1.4.1: right/bottom are exclusive).
    ClearCodec {
        destination: ExclusiveRectangle,
        bitmap_data: Vec<u8>,
    },
    /// RemoteFX Progressive tile (photos, gradients).
    /// `progressive_data` is a valid progressive block stream.
    RemoteFxProgressive {
        codec_context_id: u32,
        progressive_data: Vec<u8>,
    },
    /// H.264 AVC420 tile (video, high-motion content).
    Avc420 {
        regions: Vec<Avc420Region>,
        h264_data: Vec<u8>,
    },
}

impl GraphicsPipelineServer {
    /// Create a new GraphicsPipelineServer
    pub fn new(handler: Box<dyn GraphicsPipelineHandler>) -> Self {
        let max_frames = handler.max_frames_in_flight();
        let mut frames = FrameTracker::new();
        frames.set_max_in_flight(max_frames);

        Self {
            handler,
            state: ServerState::WaitingForCapabilities,
            negotiated_caps: None,
            codec_caps: CodecCapabilities::default(),
            surfaces: Surfaces::new(),
            frames,
            qoe: QoeCollector::new(),
            output_width: 0,
            output_height: 0,
            reset_graphics_sent: false,
            output_queue: VecDeque::new(),
            channel_id: None,
            generation: next_generation(),
            close_requested: false,
            zgfx_compressor: Compressor::new(),
            compression_mode: CompressionMode::Never,
        }
    }

    /// Create a server with ZGFX compression enabled for output.
    ///
    /// When `compression_mode` is `Auto` or `Always`, `drain_output()` will
    /// compress PDUs before ZGFX wrapping, reducing bandwidth at the cost
    /// of CPU. The compressor maintains a sliding history window across
    /// frames for back-reference efficiency.
    pub fn with_compression(handler: Box<dyn GraphicsPipelineHandler>, compression_mode: CompressionMode) -> Self {
        let mut server = Self::new(handler);
        server.compression_mode = compression_mode;
        server
    }

    /// Set desktop output dimensions for ResetGraphics.
    ///
    /// Call before `create_surface()` when the desktop size differs from
    /// the surface size (e.g. 16-pixel alignment padding).
    pub fn set_output_dimensions(&mut self, width: u16, height: u16) {
        self.output_width = width;
        self.output_height = height;
    }

    /// DVC channel ID assigned by DRDYNVC.
    ///
    /// Returns `None` before the channel has been started.
    #[must_use]
    pub fn channel_id(&self) -> Option<u32> {
        self.channel_id
    }

    /// Which output the client still expects from this pipeline.
    ///
    /// It changes whenever the client discards everything sent so far: on a
    /// mid-session CapsAdvertise, after which the server MUST "assume that the
    /// client has disregarded all the messages sent by the server prior to
    /// RDPGFX_CAPS_CONFIRM_PDU" (MS-RDPEGFX 3.2.5.18), and when the channel
    /// closes. No two pipelines in the process share a generation.
    ///
    /// Output taken by [`drain_output`](Self::drain_output) belongs to the
    /// generation current at that moment. A caller that ships it later must
    /// read both under the same lock, and drop the output if the generation
    /// has changed by the time it reaches the wire: sent after the new
    /// CapsConfirm, it would address surfaces the client no longer has.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    // ========================================================================
    // State Queries
    // ========================================================================

    /// Check if the server is ready to send frames
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.state == ServerState::Ready
    }

    /// Get the negotiated capability set
    #[must_use]
    pub fn negotiated_capabilities(&self) -> Option<&CapabilitySet> {
        self.negotiated_caps.as_ref()
    }

    /// Get codec capabilities determined from negotiation
    #[must_use]
    pub fn codec_capabilities(&self) -> &CodecCapabilities {
        &self.codec_caps
    }

    /// Check if AVC420 (H.264 4:2:0) is available
    #[must_use]
    pub fn supports_avc420(&self) -> bool {
        self.codec_caps.avc420
    }

    /// Check if AVC444 (H.264 4:4:4) is available
    #[must_use]
    pub fn supports_avc444(&self) -> bool {
        self.codec_caps.avc444
    }

    /// Check if the AVC444v2 layout (cap version >= 10.1, MS-RDPEGFX 1.7) is available
    #[must_use]
    pub fn supports_avc444v2(&self) -> bool {
        self.codec_caps.avc444v2
    }

    /// Get the graphics output buffer dimensions
    #[must_use]
    pub fn output_dimensions(&self) -> (u16, u16) {
        (self.output_width, self.output_height)
    }

    // ========================================================================
    // Surface Management
    // ========================================================================

    /// Create a new surface
    ///
    /// Queues CreateSurface PDU and returns the surface ID.
    /// Returns `None` if not ready.
    pub fn create_surface(&mut self, width: u16, height: u16) -> Option<u16> {
        self.create_surface_with_format(width, height, PixelFormat::XRgb)
    }

    /// Create a new surface with specific pixel format
    pub fn create_surface_with_format(&mut self, width: u16, height: u16, pixel_format: PixelFormat) -> Option<u16> {
        if self.state != ServerState::Ready && self.state != ServerState::Resizing {
            return None;
        }

        // MS-RDPEGFX: ResetGraphics MUST precede any CreateSurface.
        // Auto-send on first surface creation if not explicitly sent via resize().
        if !self.reset_graphics_sent {
            let desktop_width = if self.output_width > 0 {
                self.output_width
            } else {
                width
            };
            let desktop_height = if self.output_height > 0 {
                self.output_height
            } else {
                height
            };

            // MS-RDPEGFX 2.2.2.14 caps both dimensions at 32766 px — the
            // decoder rejects anything larger, so the auto-sent ResetGraphics
            // obeys the same refusal as an explicit resize().
            if u32::from(desktop_width) > MAX_RESET_GRAPHICS_WIDTH_HEIGHT
                || u32::from(desktop_height) > MAX_RESET_GRAPHICS_WIDTH_HEIGHT
            {
                warn!(
                    width = desktop_width,
                    height = desktop_height,
                    "ResetGraphics exceeds the 32766 px limit — surface not created"
                );
                return None;
            }

            // KRdp (and Windows) populate a MONITOR_PRIMARY monitor covering
            // the desktop; an empty monitor array has no reference behavior.
            self.output_queue.push_back(GfxPdu::ResetGraphics(ResetGraphicsPdu {
                width: u32::from(desktop_width),
                height: u32::from(desktop_height),
                monitors: vec![primary_monitor(desktop_width, desktop_height)],
            }));

            self.output_width = desktop_width;
            self.output_height = desktop_height;
            self.reset_graphics_sent = true;
        }

        let surface_id = self.surfaces.allocate_id();
        let surface = Surface::new(surface_id, width, height, pixel_format);

        self.output_queue.push_back(GfxPdu::CreateSurface(CreateSurfacePdu {
            surface_id,
            width,
            height,
            pixel_format,
        }));

        self.handler.on_surface_created(&surface);
        self.surfaces.insert(surface);

        debug!(surface_id, width, height, ?pixel_format, "Created surface");
        Some(surface_id)
    }

    /// Delete a surface
    ///
    /// Queues DeleteSurface PDU. Returns `false` if surface doesn't exist.
    pub fn delete_surface(&mut self, surface_id: u16) -> bool {
        if self.surfaces.remove(surface_id).is_none() {
            return false;
        }

        self.output_queue
            .push_back(GfxPdu::DeleteSurface(DeleteSurfacePdu { surface_id }));

        self.handler.on_surface_deleted(surface_id);
        debug!(surface_id, "Deleted surface");
        true
    }

    /// Map a surface to the graphics output buffer
    pub fn map_surface_to_output(&mut self, surface_id: u16, origin_x: u32, origin_y: u32) -> bool {
        let Some(surface) = self.surfaces.get_mut(surface_id) else {
            return false;
        };

        surface.is_mapped = true;
        surface.output_origin_x = origin_x;
        surface.output_origin_y = origin_y;

        self.output_queue
            .push_back(GfxPdu::MapSurfaceToOutput(MapSurfaceToOutputPdu {
                surface_id,
                output_origin_x: origin_x,
                output_origin_y: origin_y,
            }));

        debug!(surface_id, origin_x, origin_y, "Mapped surface to output");
        true
    }

    /// Get a surface by ID
    #[must_use]
    pub fn get_surface(&self, surface_id: u16) -> Option<&Surface> {
        self.surfaces.get(surface_id)
    }

    /// Get all surface IDs
    pub fn surface_ids(&self) -> impl Iterator<Item = u16> + '_ {
        self.surfaces.surface_ids()
    }

    // ========================================================================
    // Resize Handling
    // ========================================================================

    /// Resize the graphics output buffer
    ///
    /// This initiates a resize sequence:
    /// 1. Sends ResetGraphics with new dimensions
    /// 2. Deletes existing surfaces
    /// 3. Transitions to Ready state
    ///
    /// After calling this, create new surfaces for the new dimensions.
    pub fn resize(&mut self, width: u16, height: u16) {
        self.resize_with_monitors(width, height, Vec::new());
    }

    /// Resize with explicit monitor configuration.
    ///
    /// An empty `monitors` means a single primary monitor covering the new
    /// desktop: RDPGFX_RESET_GRAPHICS_PDU also updates the monitor layout
    /// (MS-RDPEGFX 2.2.2.14), and a layout with no monitor in it describes
    /// no desktop at all.
    pub fn resize_with_monitors(&mut self, width: u16, height: u16, monitors: Vec<Monitor>) {
        let monitors = if monitors.is_empty() {
            vec![primary_monitor(width, height)]
        } else {
            monitors
        };
        if self.state != ServerState::Ready {
            debug!("Cannot resize: not in Ready state");
            return;
        }

        // RDPGFX_RESET_GRAPHICS_PDU is fixed at 340 bytes, limiting to 16 monitors.
        if monitors.len() > 16 {
            warn!(
                count = monitors.len(),
                "Too many monitors for ResetGraphicsPdu (max 16)"
            );
            return;
        }

        // MS-RDPEGFX 2.2.2.14: width/height "the maximum allowed ... is
        // 32766 pixels" — the decoder rejects anything larger, so an
        // oversized value must not go on the wire in the first place.
        if u32::from(width) > MAX_RESET_GRAPHICS_WIDTH_HEIGHT
            || u32::from(height) > MAX_RESET_GRAPHICS_WIDTH_HEIGHT
        {
            warn!(width, height, "ResetGraphics exceeds the 32766 px limit — refused");
            return;
        }

        debug!(width, height, monitors = monitors.len(), "Initiating resize");

        self.state = ServerState::Resizing;
        self.output_width = width;
        self.output_height = height;

        let surface_ids: Vec<_> = self.surfaces.surface_ids().collect();
        for id in surface_ids {
            self.delete_surface(id);
        }

        // The surfaces are gone, so no outstanding frame can ever be
        // acknowledged — but the client's SUSPEND choice outlives a resize.
        self.frames.forget_frames();

        self.output_queue.push_back(GfxPdu::ResetGraphics(ResetGraphicsPdu {
            width: u32::from(width),
            height: u32::from(height),
            monitors,
        }));

        self.reset_graphics_sent = true;
        self.state = ServerState::Ready;
    }

    // ========================================================================
    // Flow Control
    // ========================================================================

    /// Check if backpressure should be applied
    ///
    /// Returns `true` if too many frames are in flight and the caller
    /// should drop or delay new frames.
    #[must_use]
    pub fn should_backpressure(&self) -> bool {
        self.frames.should_backpressure()
    }

    /// Delivery accounting for the display layer: whether the client
    /// acknowledges frames, whether a specific frame is still unconfirmed,
    /// and how long the oldest unacknowledged frame has been sitting. A
    /// frame sent is not a frame rendered — see `linrdp::gfx_display`'s
    /// debt reconciliation.
    pub fn frames_acks_suspended(&self) -> bool {
        self.frames.acks_suspended()
    }

    /// Per-frame delivery check (MS-RDPEGFX 3.2.5.13: an ack removes exactly
    /// the frame id it names — confirmations are per-frame, not cumulative).
    pub fn frames_is_unacked(&self, frame_id: u32) -> bool {
        self.frames.is_unacked(frame_id)
    }

    pub fn frames_total_acked(&self) -> u64 {
        self.frames.total_acked()
    }

    /// Whether the client sent no acknowledgment since `frame_id` shipped
    /// (lost carrier vs. slow-but-alive client).
    pub fn frames_no_ack_since(&self, frame_id: u32) -> bool {
        self.frames.no_ack_since(frame_id)
    }

    /// Retire stale frames when the window is full (orphan recovery).
    pub fn frames_expire_if_window_full(&mut self, min_age: std::time::Duration) -> usize {
        self.frames.expire_if_window_full(min_age)
    }

    /// Consume a retired frame id — its late ack is expected, not a violation.
    pub fn frames_take_retired(&mut self, frame_id: u32) -> bool {
        self.frames.take_retired(frame_id)
    }

    /// Age of one specific unacknowledged frame, if it is still outstanding.
    pub fn frames_frame_age(&self, frame_id: u32) -> Option<std::time::Duration> {
        self.frames.frame_age(frame_id)
    }

    /// Retire every unacknowledged frame at least `min_age` old (the
    /// stale-ack watchdog's recovery — see FrameTracker::expire_older_than).
    pub fn frames_expire_older_than(&mut self, min_age: std::time::Duration) -> usize {
        self.frames.expire_older_than(min_age)
    }

    pub fn frames_oldest_unacked_age(&self) -> Option<std::time::Duration> {
        self.frames.oldest_unacked_age()
    }

    /// Get the number of frames currently in flight (awaiting ACK)
    #[must_use]
    pub fn frames_in_flight(&self) -> u32 {
        self.frames.in_flight()
    }

    /// Get the last reported client queue depth
    #[must_use]
    pub fn client_queue_depth(&self) -> u32 {
        self.frames.client_queue_depth()
    }

    /// Client decode-queue depth in bytes, only while the reading still
    /// describes the present. See [`FrameTracker::fresh_client_queue_depth`].
    ///
    /// This is the throttling signal MS-RDPEGFX 3.2.5.13 names; prefer it over
    /// [`Self::client_queue_depth`], which can hand back a stale sample.
    #[must_use]
    pub fn fresh_client_queue_depth(&self) -> Option<u32> {
        self.frames.fresh_client_queue_depth()
    }

    /// Set the maximum frames in flight before backpressure
    pub fn set_max_frames_in_flight(&mut self, max: u32) {
        self.frames.set_max_in_flight(max);
    }

    // ========================================================================
    // QoE Statistics
    // ========================================================================

    /// Get a snapshot of accumulated Quality of Experience statistics.
    ///
    /// Returns `None` if no QoE reports have been received and no
    /// round-trip latency samples have been measured.
    ///
    /// QoE reports are sent by clients that support [2.2.2.13] QoE Frame
    /// Acknowledge PDUs (V10.4+). Round-trip latency is measured for all
    /// EGFX versions from frame send to acknowledgment.
    ///
    /// [2.2.2.13]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpegfx/40c1ada9-db39-407b-a760-fca4b3e9cc35
    #[must_use]
    pub fn qoe_snapshot(&self) -> Option<QoeSnapshot> {
        if self.qoe.total_reports == 0 && self.qoe.total_rtt_samples == 0 {
            return None;
        }
        Some(self.qoe.snapshot())
    }

    /// Reset accumulated QoE statistics.
    ///
    /// Useful when starting a new measurement window (e.g., after a resize).
    pub fn reset_qoe(&mut self) {
        self.qoe.clear();
    }

    // ========================================================================
    // Frame Sending
    // ========================================================================

    /// Convert timestamp in milliseconds to Timestamp struct
    #[expect(
        clippy::as_conversions,
        reason = "arithmetic results bounded and fit in target types"
    )]
    fn make_timestamp(timestamp_ms: u32) -> Timestamp {
        Timestamp {
            milliseconds: (timestamp_ms % 1000) as u16,
            seconds: ((timestamp_ms / 1000) % 60) as u8,
            minutes: ((timestamp_ms / 60000) % 60) as u8,
            hours: ((timestamp_ms / 3600000) % 24) as u16,
        }
    }

    /// Compute bounding rectangle from regions.
    ///
    /// `Avc420Region` and the wire-format `RDPGFX_RECT16` both use exclusive
    /// right and bottom bounds.
    fn compute_dest_rect(regions: &[Avc420Region], default_width: u16, default_height: u16) -> ExclusiveRectangle {
        if let Some(first) = regions.first() {
            let mut left = first.left;
            let mut top = first.top;
            let mut right = first.right;
            let mut bottom = first.bottom;

            for r in regions.iter().skip(1) {
                left = left.min(r.left);
                top = top.min(r.top);
                right = right.max(r.right);
                bottom = bottom.max(r.bottom);
            }

            ExclusiveRectangle {
                left,
                top,
                right,
                bottom,
            }
        } else {
            ExclusiveRectangle {
                left: 0,
                top: 0,
                right: default_width,
                bottom: default_height,
            }
        }
    }

    /// Queue an H.264 AVC420 frame for transmission
    ///
    /// Returns `Some(frame_id)` if queued, `None` if backpressure is active,
    /// server not ready, or AVC420 not supported.
    pub fn send_avc420_frame(
        &mut self,
        surface_id: u16,
        h264_data: &[u8],
        regions: &[Avc420Region],
        timestamp_ms: u32,
    ) -> Option<u32> {
        if !self.is_ready() {
            return None;
        }
        if !self.supports_avc420() {
            return None;
        }
        if self.should_backpressure() {
            self.qoe.record_backpressure();
            return None;
        }

        let surface = self.surfaces.get(surface_id)?;

        let timestamp = Self::make_timestamp(timestamp_ms);
        let frame_id = self.frames.begin_frame(timestamp);

        let encoded_stream = encode_avc420_bitmap_stream(regions, h264_data);
        let target_rect = Self::compute_dest_rect(regions, surface.width, surface.height);

        // MS-RDPEGFX requires three-PDU sequence per frame
        self.output_queue
            .push_back(GfxPdu::StartFrame(StartFramePdu { timestamp, frame_id }));

        self.output_queue.push_back(GfxPdu::WireToSurface1(WireToSurface1Pdu {
            surface_id,
            codec_id: Codec1Type::Avc420,
            pixel_format: surface.pixel_format,
            destination_rectangle: target_rect,
            bitmap_data: encoded_stream,
        }));

        self.output_queue.push_back(GfxPdu::EndFrame(EndFramePdu { frame_id }));

        Some(frame_id)
    }

    /// Queue an H.264 AVC444 frame for transmission
    ///
    /// AVC444 uses two streams: luma (Y) and chroma (UV). Set `chroma_data` to
    /// `None` for luma-only transmission.
    ///
    /// Returns `Some(frame_id)` if queued, `None` if not supported or backpressured.
    pub fn send_avc444_frame(
        &mut self,
        surface_id: u16,
        luma_data: &[u8],
        luma_regions: &[Avc420Region],
        chroma_data: Option<&[u8]>,
        chroma_regions: Option<&[Avc420Region]>,
        timestamp_ms: u32,
    ) -> Option<u32> {
        let (encoding, stream2_data, stream2_regions) =
            if let (Some(chroma_data), Some(chroma_regions)) = (chroma_data, chroma_regions) {
                (Encoding::LUMA_AND_CHROMA, Some(chroma_data), Some(chroma_regions))
            } else {
                (Encoding::LUMA, None, None)
            };

        self.send_avc444_frame_with_encoding(
            Codec1Type::Avc444,
            surface_id,
            encoding,
            luma_data,
            luma_regions,
            stream2_data,
            stream2_regions,
            timestamp_ms,
        )
    }

    /// Queue an H.264 AVC444v2 frame for transmission.
    ///
    /// `encoding` selects the AVC444v2 stream layout: LC=0 carries luma in
    /// stream 1 and chroma in stream 2, LC=1 carries luma in stream 1, and LC=2
    /// carries chroma in stream 1.
    ///
    /// Returns `Some(frame_id)` if queued, `None` if the stream shape is
    /// invalid, AVC444 is not supported, or backpressure is active.
    ///
    /// [2.2.4.6 RFX_AVC444V2_BITMAP_STREAM]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpegfx/3b337b87-f478-4786-a63b-97794aa72075
    #[expect(
        clippy::too_many_arguments,
        reason = "the public API mirrors the two AVC444v2 streams"
    )]
    pub fn send_avc444v2_frame(
        &mut self,
        surface_id: u16,
        encoding: Encoding,
        stream1_data: &[u8],
        stream1_regions: &[Avc420Region],
        stream2_data: Option<&[u8]>,
        stream2_regions: Option<&[Avc420Region]>,
        timestamp_ms: u32,
    ) -> Option<u32> {
        self.send_avc444_frame_with_encoding(
            Codec1Type::Avc444v2,
            surface_id,
            encoding,
            stream1_data,
            stream1_regions,
            stream2_data,
            stream2_regions,
            timestamp_ms,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the shared implementation receives both AVC444 streams"
    )]
    fn send_avc444_frame_with_encoding(
        &mut self,
        codec_id: Codec1Type,
        surface_id: u16,
        encoding: Encoding,
        stream1_data: &[u8],
        stream1_regions: &[Avc420Region],
        stream2_data: Option<&[u8]>,
        stream2_regions: Option<&[Avc420Region]>,
        timestamp_ms: u32,
    ) -> Option<u32> {
        let valid_stream_shape = if encoding == Encoding::LUMA_AND_CHROMA {
            stream2_data.is_some() && stream2_regions.is_some()
        } else if encoding == Encoding::LUMA || encoding == Encoding::CHROMA {
            stream2_data.is_none() && stream2_regions.is_none()
        } else {
            false
        };
        if !valid_stream_shape {
            return None;
        }

        if !self.is_ready() {
            return None;
        }
        if !self.supports_avc444() {
            return None;
        }
        if self.should_backpressure() {
            self.qoe.record_backpressure();
            return None;
        }

        let surface = self.surfaces.get(surface_id)?;

        let timestamp = Self::make_timestamp(timestamp_ms);
        let frame_id = self.frames.begin_frame(timestamp);

        let stream1_rectangles: Vec<_> = stream1_regions.iter().map(Avc420Region::to_rectangle).collect();
        let stream1_quant_vals: Vec<_> = stream1_regions.iter().map(Avc420Region::to_quant_quality).collect();

        let stream1 = Avc420BitmapStream {
            rectangles: stream1_rectangles,
            quant_qual_vals: stream1_quant_vals,
            data: stream1_data,
        };

        let stream2 = if encoding == Encoding::LUMA_AND_CHROMA {
            let stream2_data = stream2_data?;
            let stream2_regions = stream2_regions?;
            let stream2_rectangles: Vec<_> = stream2_regions.iter().map(Avc420Region::to_rectangle).collect();
            let stream2_quant_vals: Vec<_> = stream2_regions.iter().map(Avc420Region::to_quant_quality).collect();

            Some(Avc420BitmapStream {
                rectangles: stream2_rectangles,
                quant_qual_vals: stream2_quant_vals,
                data: stream2_data,
            })
        } else {
            None
        };

        let avc444_stream = Avc444BitmapStream {
            encoding,
            stream1,
            stream2,
        };

        let encoded_stream = encode_avc444_bitmap_stream(&avc444_stream);
        let target_rect = if let Some(stream2_regions) = stream2_regions {
            Self::compute_dest_rect_for_streams(stream1_regions, stream2_regions, surface.width, surface.height)
        } else {
            Self::compute_dest_rect(stream1_regions, surface.width, surface.height)
        };

        self.output_queue
            .push_back(GfxPdu::StartFrame(StartFramePdu { timestamp, frame_id }));

        self.output_queue.push_back(GfxPdu::WireToSurface1(WireToSurface1Pdu {
            surface_id,
            codec_id,
            pixel_format: surface.pixel_format,
            destination_rectangle: target_rect,
            bitmap_data: encoded_stream,
        }));

        self.output_queue.push_back(GfxPdu::EndFrame(EndFramePdu { frame_id }));

        Some(frame_id)
    }

    fn compute_dest_rect_for_streams(
        stream1_regions: &[Avc420Region],
        stream2_regions: &[Avc420Region],
        default_width: u16,
        default_height: u16,
    ) -> ExclusiveRectangle {
        let stream1 = Self::compute_dest_rect(stream1_regions, default_width, default_height);
        let stream2 = Self::compute_dest_rect(stream2_regions, default_width, default_height);

        ExclusiveRectangle {
            left: stream1.left.min(stream2.left),
            top: stream1.top.min(stream2.top),
            right: stream1.right.max(stream2.right),
            bottom: stream1.bottom.max(stream2.bottom),
        }
    }

    /// Queue a pre-encoded RDP6 Planar bitmap stream for transmission via EGFX.
    ///
    /// `planar_data` must represent a bitmap with the supplied destination
    /// dimensions and use the target surface's pixel format.
    ///
    /// Returns `Some(frame_id)` if queued, `None` if the server is not ready,
    /// the surface does not exist, the destination exceeds the surface, or
    /// backpressure is active.
    pub fn send_planar_frame(
        &mut self,
        surface_id: u16,
        planar_data: &[u8],
        dest_width: u16,
        dest_height: u16,
        timestamp_ms: u32,
    ) -> Option<u32> {
        if !self.is_ready() {
            return None;
        }
        if self.should_backpressure() {
            self.qoe.record_backpressure();
            return None;
        }

        let surface = self.surfaces.get(surface_id)?;
        if dest_width > surface.width || dest_height > surface.height {
            return None;
        }

        let timestamp = Self::make_timestamp(timestamp_ms);
        let frame_id = self.frames.begin_frame(timestamp);
        let destination_rectangle = ExclusiveRectangle {
            left: 0,
            top: 0,
            right: dest_width,
            bottom: dest_height,
        };

        self.output_queue
            .push_back(GfxPdu::StartFrame(StartFramePdu { timestamp, frame_id }));

        self.output_queue.push_back(GfxPdu::WireToSurface1(WireToSurface1Pdu {
            surface_id,
            codec_id: Codec1Type::Planar,
            pixel_format: surface.pixel_format,
            destination_rectangle,
            bitmap_data: planar_data.to_vec(),
        }));

        self.output_queue.push_back(GfxPdu::EndFrame(EndFramePdu { frame_id }));

        Some(frame_id)
    }

    /// Queue an uncompressed bitmap frame for transmission via EGFX
    ///
    /// Sends raw pixel data through `WireToSurface1` with `Codec1Type::Uncompressed`.
    /// Used for V8 clients that support EGFX but not H.264 (AVC420/AVC444).
    ///
    /// The `bitmap_data` should be in the surface's pixel format (typically XRGB).
    ///
    /// Returns `Some(frame_id)` if queued, `None` if not ready or backpressured.
    pub fn send_uncompressed_frame(
        &mut self,
        surface_id: u16,
        bitmap_data: &[u8],
        dest_width: u16,
        dest_height: u16,
        timestamp_ms: u32,
    ) -> Option<u32> {
        if !self.is_ready() {
            return None;
        }
        if self.should_backpressure() {
            self.qoe.record_backpressure();
            return None;
        }

        let surface = self.surfaces.get(surface_id)?;

        let timestamp = Self::make_timestamp(timestamp_ms);
        let frame_id = self.frames.begin_frame(timestamp);

        let dest_rect = ExclusiveRectangle {
            left: 0,
            top: 0,
            right: dest_width,
            bottom: dest_height,
        };

        self.output_queue
            .push_back(GfxPdu::StartFrame(StartFramePdu { timestamp, frame_id }));

        self.output_queue.push_back(GfxPdu::WireToSurface1(WireToSurface1Pdu {
            surface_id,
            codec_id: Codec1Type::Uncompressed,
            pixel_format: surface.pixel_format,
            destination_rectangle: dest_rect,
            bitmap_data: bitmap_data.to_vec(),
        }));

        self.output_queue.push_back(GfxPdu::EndFrame(EndFramePdu { frame_id }));

        Some(frame_id)
    }

    /// Queue a RemoteFX Progressive frame for transmission.
    ///
    /// Progressive frames use `WireToSurface2Pdu` with a pre-encoded progressive
    /// block stream as the bitmap payload. The `codec_context_id` associates
    /// this data with persistent tile state on the client.
    ///
    /// The `progressive_data` must be a valid progressive block stream
    /// (SYNC + CONTEXT + FRAME_BEGIN + REGION + FRAME_END) as produced by
    /// `ironrdp_pdu::codecs::rfx::progressive::encode_progressive_stream()`.
    ///
    /// Returns `Some(frame_id)` if queued, `None` if not ready or backpressured.
    pub fn send_remotefx_progressive_frame(
        &mut self,
        surface_id: u16,
        codec_context_id: u32,
        progressive_data: Vec<u8>,
        timestamp_ms: u32,
    ) -> Option<u32> {
        if !self.is_ready() {
            return None;
        }
        if self.should_backpressure() {
            return None;
        }

        let surface = self.surfaces.get(surface_id)?;

        let timestamp = Self::make_timestamp(timestamp_ms);
        let frame_id = self.frames.begin_frame(timestamp);

        self.output_queue
            .push_back(GfxPdu::StartFrame(StartFramePdu { timestamp, frame_id }));

        self.output_queue.push_back(GfxPdu::WireToSurface2(WireToSurface2Pdu {
            surface_id,
            codec_id: Codec2Type::RemoteFxProgressive,
            codec_context_id,
            pixel_format: surface.pixel_format,
            bitmap_data: progressive_data,
        }));

        self.output_queue.push_back(GfxPdu::EndFrame(EndFramePdu { frame_id }));

        Some(frame_id)
    }

    /// Queue a ClearCodec frame for transmission.
    ///
    /// ClearCodec is a mandatory lossless codec for all EGFX versions. It
    /// provides excellent compression for text, UI elements, and icons.
    ///
    /// `bitmap_data` should be a pre-encoded ClearCodec bitmap stream
    /// (as produced by `ironrdp_graphics::clearcodec::ClearCodecEncoder`).
    ///
    /// Returns `Some(frame_id)` if queued, `None` if backpressure is active
    /// or the server is not ready.
    pub fn send_clearcodec_frame(
        &mut self,
        surface_id: u16,
        destination_rectangle: ExclusiveRectangle,
        bitmap_data: Vec<u8>,
        timestamp_ms: u32,
    ) -> Option<u32> {
        if !self.is_ready() {
            return None;
        }
        if self.should_backpressure() {
            self.qoe.record_backpressure();
            return None;
        }

        let surface = self.surfaces.get(surface_id)?;

        let timestamp = Self::make_timestamp(timestamp_ms);
        let frame_id = self.frames.begin_frame(timestamp);

        self.output_queue
            .push_back(GfxPdu::StartFrame(StartFramePdu { timestamp, frame_id }));

        self.output_queue.push_back(GfxPdu::WireToSurface1(WireToSurface1Pdu {
            surface_id,
            codec_id: Codec1Type::ClearCodec,
            pixel_format: surface.pixel_format,
            destination_rectangle,
            bitmap_data,
        }));

        self.output_queue.push_back(GfxPdu::EndFrame(EndFramePdu { frame_id }));

        Some(frame_id)
    }

    // ========================================================================
    // Mixed-Codec Frame Support
    // ========================================================================

    /// Queue a mixed-codec frame containing tiles encoded with different codecs.
    ///
    /// This is the core of multi-codec EGFX: a single frame update can contain
    /// ClearCodec tiles (lossless text), Progressive tiles (photos), and H.264
    /// tiles (video), all sent between one `StartFrame`/`EndFrame` pair.
    ///
    /// This matches how Azure VDI achieves its visual quality — each tile uses
    /// the codec best suited to its content type.
    ///
    /// Returns `Some(frame_id)` if queued, `None` if not ready or backpressured.
    pub fn send_mixed_frame(
        &mut self,
        surface_id: u16,
        tiles: Vec<MixedTilePayload>,
        timestamp_ms: u32,
    ) -> Option<u32> {
        if !self.is_ready() {
            return None;
        }
        if self.should_backpressure() {
            return None;
        }
        if tiles.is_empty() {
            return None;
        }

        let surface = self.surfaces.get(surface_id)?;
        let pixel_format = surface.pixel_format;

        let timestamp = Self::make_timestamp(timestamp_ms);
        let frame_id = self.frames.begin_frame(timestamp);

        self.output_queue
            .push_back(GfxPdu::StartFrame(StartFramePdu { timestamp, frame_id }));

        for tile in tiles {
            match tile {
                MixedTilePayload::ClearCodec {
                    destination,
                    bitmap_data,
                } => {
                    self.output_queue.push_back(GfxPdu::WireToSurface1(WireToSurface1Pdu {
                        surface_id,
                        codec_id: Codec1Type::ClearCodec,
                        pixel_format,
                        destination_rectangle: destination,
                        bitmap_data,
                    }));
                }
                MixedTilePayload::RemoteFxProgressive {
                    codec_context_id,
                    progressive_data,
                } => {
                    self.output_queue.push_back(GfxPdu::WireToSurface2(WireToSurface2Pdu {
                        surface_id,
                        codec_id: Codec2Type::RemoteFxProgressive,
                        codec_context_id,
                        pixel_format,
                        bitmap_data: progressive_data,
                    }));
                }
                MixedTilePayload::Avc420 { regions, h264_data } => {
                    let encoded_stream = encode_avc420_bitmap_stream(&regions, &h264_data);
                    let target_rect = Self::compute_dest_rect(&regions, surface.width, surface.height);

                    self.output_queue.push_back(GfxPdu::WireToSurface1(WireToSurface1Pdu {
                        surface_id,
                        codec_id: Codec1Type::Avc420,
                        pixel_format,
                        destination_rectangle: target_rect,
                        bitmap_data: encoded_stream,
                    }));
                }
            }
        }

        self.output_queue.push_back(GfxPdu::EndFrame(EndFramePdu { frame_id }));

        Some(frame_id)
    }

    // ========================================================================
    // Output Management
    // ========================================================================

    /// Drain the output queue, ZGFX-wrapping each PDU for DVC transmission.
    ///
    /// Each `GfxPdu` is encoded to bytes then wrapped in uncompressed ZGFX
    /// segment format. Windows clients expect this wrapping on the EGFX DVC.
    ///
    /// # Panics
    ///
    /// Panics if a `GfxPdu` fails to encode. This indicates a bug in the PDU
    /// encoding logic, not a runtime condition.
    #[expect(clippy::as_conversions, reason = "Box<T> to Box<dyn Trait> coercion")]
    pub fn drain_output(&mut self) -> Vec<DvcMessage> {
        let mode = self.compression_mode;
        let pdus: Vec<_> = self.output_queue.drain(..).collect();

        // D2: ZGFX compression timing. drain_output runs synchronously on the
        // event-dispatch thread and is held under both `this.lock()` and the
        // SharedWriter lock — so any slowness here blocks both inbound PDU
        // processing AND outbound writes. Sum per-PDU compress times; log
        // INFO if the batch exceeded a budget so operators can see when ZGFX
        // is the limiter on a slow VM.
        let drain_start = Instant::now();
        let mut total_uncompressed: usize = 0;
        let mut total_compressed: usize = 0;
        let pdu_count = pdus.len();

        // The encoded bytes of each frame, from its StartFrame to its
        // EndFrame, for the byte limit in `should_backpressure`.
        let mut frame: Option<(u32, usize)> = None;
        let mut frame_sizes = Vec::new();

        let messages: Vec<DvcMessage> = pdus
            .into_iter()
            .map(|pdu| {
                match &pdu {
                    GfxPdu::StartFrame(start) => frame = Some((start.frame_id, 0)),
                    GfxPdu::EndFrame(end) => {
                        if let Some((frame_id, bytes)) = frame.take().filter(|(id, _)| *id == end.frame_id) {
                            frame_sizes.push((frame_id, bytes + pdu.size()));
                        }
                    }
                    _ => {}
                }
                if let Some((_, bytes)) = frame.as_mut() {
                    *bytes += pdu.size();
                }
                let pdu_name = pdu.name();
                let pdu_size = pdu.size();
                let mut pdu_bytes = vec![0u8; pdu_size];
                let mut cursor = WriteCursor::new(&mut pdu_bytes);
                pdu.encode(&mut cursor).expect("GfxPdu encoding should not fail");
                total_uncompressed += pdu_size;

                let wrapped = match mode {
                    CompressionMode::Never => wrap_uncompressed(&pdu_bytes),
                    _ => compress_and_wrap_egfx(&pdu_bytes, &mut self.zgfx_compressor, mode)
                        .unwrap_or_else(|_| wrap_uncompressed(&pdu_bytes)),
                };
                total_compressed += wrapped.len();
                trace!(pdu_name, pdu_size, wrapped = wrapped.len(), mode = ?mode, "ZGFX output");

                Box::new(ZgfxWrappedBytes {
                    bytes: wrapped,
                    pdu_name,
                }) as DvcMessage
            })
            .collect();
        for (frame_id, bytes) in frame_sizes {
            self.frames.set_frame_size(frame_id, bytes);
        }

        // D2: log batch timing. INFO threshold at 10ms — anything above is
        // significant for the per-frame budget. Always log at DEBUG so the
        // ZGFX ratio is visible during normal debug sessions.
        let elapsed = drain_start.elapsed();
        if elapsed >= Duration::from_millis(10) {
            tracing::info!(
                pdu_count,
                total_uncompressed,
                total_compressed,
                ratio = format!("{:.2}", total_uncompressed as f32 / total_compressed.max(1) as f32),
                drain_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
                mode = ?mode,
                "EGFX drain_output (ZGFX compress) slow"
            );
        } else if pdu_count > 0 {
            tracing::debug!(
                pdu_count,
                total_uncompressed,
                total_compressed,
                ratio = format!("{:.2}", total_uncompressed as f32 / total_compressed.max(1) as f32),
                drain_us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX),
                mode = ?mode,
                "EGFX drain_output"
            );
        }
        messages
    }

    /// Check if there are pending PDUs to send
    #[must_use]
    pub fn has_pending_output(&self) -> bool {
        !self.output_queue.is_empty()
    }

    // ========================================================================
    // Internal Message Handlers
    // ========================================================================

    fn handle_capabilities_advertise(&mut self, pdu: CapabilitiesAdvertisePdu) {
        // Mid-session re-advertise: the client (mstsc, macOS Windows App)
        // restarts its graphics pipeline this way after a decoder error.
        //
        // MS-RDPEGFX 3.2.5.18: "If the RDPGFX_CAPS_ADVERTISE_PDU is received
        // again during the session after the initial RDPGFX_CAPS_CONFIRM_PDU
        // message has been sent with the version field set to
        // RDPGFX_CAPSET_VERSION103 or later, the server MUST resend the
        // RDPGFX_CAPS_CONFIRM_PDU message to the client. The server MUST also
        // reset the protocol to the initial state and assume that the client
        // has disregarded all the messages sent by the server prior to
        // RDPGFX_CAPS_CONFIRM_PDU in this channel."
        //
        // So everything queued before the confirm is void, every surface is
        // gone on the client, and no frame we sent will ever be acknowledged.
        // Leaving that state in place is what killed the session: further
        // WireToSurface1 commands addressed a surface the client no longer
        // had, and `unacknowledged` stayed pinned at max_in_flight so
        // backpressure blocked every frame after it.
        let is_readvertise = self.state == ServerState::Ready;
        if is_readvertise {
            debug!("EGFX: mid-session CapsAdvertise — resetting pipeline state (MS-RDPEGFX 3.2.5.18)");

            // Drop everything queued before the confirm; the client discards
            // it anyway, and surface commands for surfaces it no longer has
            // are exactly what trips protocol error 0xD06. Must happen before
            // CapabilitiesConfirm is pushed below.
            self.output_queue.clear();
            // No DeleteSurface on the wire: the client already dropped these
            // and treats a stray delete as a protocol violation. Surface ids
            // restart from 0, matching a fresh channel.
            self.surfaces.reset_for_reinit();
            self.frames.clear();
            // Output already drained but not yet on the wire is void too.
            self.generation = next_generation();
            // Force ResetGraphics ahead of the next CreateSurface.
            self.reset_graphics_sent = false;
            if self.compression_mode != CompressionMode::Never {
                // The client resets its ZGFX decompression history too; a
                // back-reference into our pre-reset history would decode to
                // garbage on its side.
                self.zgfx_compressor = Compressor::new();
            }
        }

        self.handler.capabilities_advertise(&pdu);
        let server_caps = self.handler.preferred_capabilities();

        // Parse client raw caps into typed. Unknown versions are skipped for
        // negotiation (the raw form is still observable in `pdu`), and so is a
        // set of a known version that does not parse: MS-RDPEGFX 3.2.5.18 asks
        // for a CapsConfirm to every advertise, so one bad set must not cost
        // the others.
        let mut client_caps = Vec::with_capacity(pdu.0.len());
        for raw in &pdu.0 {
            match raw.parsed() {
                Ok(Some(cap)) => client_caps.push(cap),
                Ok(None) => {}
                Err(e) => warn!(error = ?e, "Skipping a malformed client capability set"),
            }
        }

        // MS-RDPEGFX 3.2.5.19: when none of the advertised sets is supported,
        // the server "SHOULD close the dynamic virtual channel" instead of
        // confirming one.
        let Some(negotiated) = negotiate_capabilities(&client_caps, &server_caps) else {
            warn!(
                advertised = pdu.0.len(),
                "No capability set in common with the client; closing the graphics channel"
            );
            self.close_requested = true;
            return;
        };
        let negotiated = sanitize_capabilities_for_confirm(negotiated);

        self.codec_caps = CodecCapabilities::from_capability_set(&negotiated);
        self.state = ServerState::Ready;
        let negotiated = self.negotiated_caps.insert(negotiated);

        self.output_queue
            .push_back(GfxPdu::CapabilitiesConfirm(CapabilitiesConfirmPdu::from_typed(
                negotiated,
            )));

        self.handler.on_ready(negotiated);
    }

    fn handle_frame_acknowledge(&mut self, pdu: FrameAcknowledgePdu) {
        let queue_depth = pdu.queue_depth.to_u32();
        let suspended = queue_depth == SUSPEND_FRAME_ACK_QUEUE_DEPTH;

        if let Some(info) = self.frames.acknowledge(pdu.frame_id, queue_depth) {
            let rtt = info.sent_at.elapsed();
            self.qoe.record_rtt(rtt);
            self.qoe.record_frame_ack(info.size_bytes);
            // DEBUG: visible at default log levels. FrameAcknowledge is the
            // single most important signal in the EGFX flow-control loop —
            // without it the server cannot decide when to release backpressure.
            // Logging at TRACE only made the loop invisible under normal
            // operator-friendly log levels.
            debug!(
                frame_id = pdu.frame_id,
                latency_us = u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX),
                queue_depth,
                suspended,
                in_flight_after = self.frames.in_flight(),
                "EGFX FrameAcknowledge received"
            );
        } else if self.frames.was_untracked(pdu.frame_id) {
            // A frame sent while acknowledgements were suspended: nothing
            // was recorded for it (MS-RDPEGFX 3.2.5.13).
            debug!(
                frame_id = pdu.frame_id,
                queue_depth, "EGFX FrameAcknowledge for a frame sent while acknowledgements were suspended"
            );
        } else if self.frames.take_retired(pdu.frame_id) {
            // A frame the stale-ack recovery retired: the client confirmed it
            // late (slow decoder, deep queue). Expected, not a violation.
            debug!(
                frame_id = pdu.frame_id,
                queue_depth, "EGFX FrameAcknowledge for a frame retired by the stale-ack recovery"
            );
        } else {
            // PROTOCOL COMPLIANCE: per MS-RDPEGFX 2.2.4.3 the client MUST only
            // acknowledge frame_ids the server has sent. An ack for an unknown
            // frame_id indicates either client misbehavior, a server bug
            // (frame_id reuse), or a session reset out of sync.
            warn!(
                frame_id = pdu.frame_id,
                queue_depth, "EGFX FrameAcknowledge for UNKNOWN frame_id, protocol violation or stale ack"
            );
        }

        self.handler
            .on_frame_ack(pdu.frame_id, queue_depth, pdu.total_frames_decoded);
    }

    fn handle_qoe_frame_acknowledge(&mut self, pdu: QoeFrameAcknowledgePdu) {
        let metrics = QoeMetrics {
            frame_id: pdu.frame_id,
            timestamp: pdu.timestamp,
            time_diff_se: pdu.time_diff_se,
            time_diff_dr: pdu.time_diff_dr,
        };

        self.qoe.record_qoe(&metrics);
        self.handler.on_qoe_metrics(metrics);
    }

    fn handle_cache_import_offer(&mut self, pdu: CacheImportOfferPdu) {
        let accepted = self.handler.on_cache_import_offer(&pdu);

        self.output_queue
            .push_back(GfxPdu::CacheImportReply(CacheImportReplyPdu { cache_slots: accepted }));
    }
}

impl_as_any!(GraphicsPipelineServer);

impl DvcProcessor for GraphicsPipelineServer {
    fn channel_name(&self) -> &str {
        CHANNEL_NAME
    }

    fn start(&mut self, channel_id: u32) -> PduResult<Vec<DvcMessage>> {
        self.channel_id = Some(channel_id);
        debug!(channel_id, "EGFX channel started");
        Ok(vec![])
    }

    fn close_requested(&self) -> bool {
        self.close_requested
    }

    fn close(&mut self, _channel_id: u32) {
        debug!("EGFX channel closed");
        self.state = ServerState::Closed;
        self.generation = next_generation();
        self.reset_graphics_sent = false;
        self.handler.on_close();
    }

    fn process(&mut self, _channel_id: u32, payload: &[u8]) -> PduResult<Vec<DvcMessage>> {
        let pdu = decode(payload).map_err(|e| decode_err!(e))?;

        // Single-source dispatch log. DEBUG level so operators see every
        // client→server EGFX PDU at default debug builds without having to
        // enable TRACE (which floods on the encode side).
        // PROTOCOL COMPLIANCE: client-bound PDU types per MS-RDPEGFX 2.2:
        // CapabilitiesAdvertise (2.2.1.1), FrameAcknowledge (2.2.4.3),
        // QoeFrameAcknowledge (2.2.4.4), CacheImportOffer (2.2.2.16).
        // Anything else lands in the `_` arm as `warn!("Unhandled")`.
        let pdu_kind = match &pdu {
            GfxPdu::CapabilitiesAdvertise(_) => "CapabilitiesAdvertise",
            GfxPdu::FrameAcknowledge(_) => "FrameAcknowledge",
            GfxPdu::QoeFrameAcknowledge(_) => "QoeFrameAcknowledge",
            GfxPdu::CacheImportOffer(_) => "CacheImportOffer",
            _ => "other",
        };
        debug!(pdu_kind, payload_len = payload.len(), "EGFX DVC PDU received");

        match pdu {
            GfxPdu::CapabilitiesAdvertise(pdu) => {
                self.handle_capabilities_advertise(pdu);
            }
            GfxPdu::FrameAcknowledge(pdu) => {
                self.handle_frame_acknowledge(pdu);
            }
            GfxPdu::QoeFrameAcknowledge(pdu) => {
                self.handle_qoe_frame_acknowledge(pdu);
            }
            GfxPdu::CacheImportOffer(pdu) => {
                self.handle_cache_import_offer(pdu);
            }
            _ => {
                warn!(?pdu, "Unhandled client GFX PDU");
            }
        }

        Ok(self.drain_output())
    }
}

impl DvcServerProcessor for GraphicsPipelineServer {}

/// The single primary monitor covering a `width`x`height` desktop.
///
/// TS_MONITOR_DEF bounds are inclusive (MS-RDPBCGR 2.2.1.3.6.1): a 1920x1080
/// desktop is right = 1919, bottom = 1079.
fn primary_monitor(width: u16, height: u16) -> Monitor {
    Monitor {
        left: 0,
        top: 0,
        right: i32::from(width.max(1)) - 1,
        bottom: i32::from(height.max(1)) - 1,
        flags: MonitorFlags::PRIMARY,
    }
}

// ============================================================================
// AVC444 Encoding Helper
// ============================================================================

/// Encode an AVC444 bitmap stream to bytes
fn encode_avc444_bitmap_stream(stream: &Avc444BitmapStream<'_>) -> Vec<u8> {
    use ironrdp_pdu::Encode as _;

    let size = stream.size();
    let mut buf = vec![0u8; size];
    let mut cursor = WriteCursor::new(&mut buf);

    stream
        .encode(&mut cursor)
        .expect("encode_avc444_bitmap_stream: encoding failed");

    buf
}

#[cfg(test)]
mod capability_negotiation_tests {
    use super::*;

    #[test]
    fn preserves_client_avc_disabled_constraint() {
        let cases = [
            (
                CapabilitySet::V10 {
                    flags: CapabilitiesV10Flags::AVC_DISABLED | CapabilitiesV10Flags::SMALL_CACHE,
                },
                CapabilitySet::V10 {
                    flags: CapabilitiesV10Flags::SMALL_CACHE,
                },
            ),
            (
                CapabilitySet::V10_2 {
                    flags: CapabilitiesV10Flags::AVC_DISABLED | CapabilitiesV10Flags::SMALL_CACHE,
                },
                CapabilitySet::V10_2 {
                    flags: CapabilitiesV10Flags::SMALL_CACHE,
                },
            ),
            (
                CapabilitySet::V10_3 {
                    flags: CapabilitiesV103Flags::AVC_DISABLED,
                },
                CapabilitySet::V10_3 {
                    flags: CapabilitiesV103Flags::empty(),
                },
            ),
            (
                CapabilitySet::V10_4 {
                    flags: CapabilitiesV104Flags::AVC_DISABLED | CapabilitiesV104Flags::SMALL_CACHE,
                },
                CapabilitySet::V10_4 {
                    flags: CapabilitiesV104Flags::SMALL_CACHE,
                },
            ),
            (
                CapabilitySet::V10_5 {
                    flags: CapabilitiesV104Flags::AVC_DISABLED | CapabilitiesV104Flags::SMALL_CACHE,
                },
                CapabilitySet::V10_5 {
                    flags: CapabilitiesV104Flags::SMALL_CACHE,
                },
            ),
            (
                CapabilitySet::V10_6 {
                    flags: CapabilitiesV104Flags::AVC_DISABLED | CapabilitiesV104Flags::SMALL_CACHE,
                },
                CapabilitySet::V10_6 {
                    flags: CapabilitiesV104Flags::SMALL_CACHE,
                },
            ),
            (
                CapabilitySet::V10_6Err {
                    flags: CapabilitiesV104Flags::AVC_DISABLED | CapabilitiesV104Flags::SMALL_CACHE,
                },
                CapabilitySet::V10_6Err {
                    flags: CapabilitiesV104Flags::SMALL_CACHE,
                },
            ),
            (
                CapabilitySet::V10_7 {
                    flags: CapabilitiesV107Flags::AVC_DISABLED | CapabilitiesV107Flags::SMALL_CACHE,
                },
                CapabilitySet::V10_7 {
                    flags: CapabilitiesV107Flags::SMALL_CACHE,
                },
            ),
        ];

        for (client, server) in cases {
            assert_eq!(
                negotiate_capabilities(core::slice::from_ref(&client), &[server]),
                Some(client)
            );
        }
    }

    #[test]
    fn removes_avc_thin_client_from_malformed_avc_disabled_capabilities() {
        let cases = [
            (
                CapabilitySet::V10_3 {
                    flags: CapabilitiesV103Flags::AVC_DISABLED | CapabilitiesV103Flags::AVC_THIN_CLIENT,
                },
                CapabilitySet::V10_3 {
                    flags: CapabilitiesV103Flags::AVC_THIN_CLIENT,
                },
                CapabilitySet::V10_3 {
                    flags: CapabilitiesV103Flags::AVC_DISABLED,
                },
            ),
            (
                CapabilitySet::V10_4 {
                    flags: CapabilitiesV104Flags::AVC_DISABLED
                        | CapabilitiesV104Flags::AVC_THIN_CLIENT
                        | CapabilitiesV104Flags::SMALL_CACHE,
                },
                CapabilitySet::V10_4 {
                    flags: CapabilitiesV104Flags::AVC_THIN_CLIENT | CapabilitiesV104Flags::SMALL_CACHE,
                },
                CapabilitySet::V10_4 {
                    flags: CapabilitiesV104Flags::AVC_DISABLED | CapabilitiesV104Flags::SMALL_CACHE,
                },
            ),
            (
                CapabilitySet::V10_5 {
                    flags: CapabilitiesV104Flags::AVC_DISABLED
                        | CapabilitiesV104Flags::AVC_THIN_CLIENT
                        | CapabilitiesV104Flags::SMALL_CACHE,
                },
                CapabilitySet::V10_5 {
                    flags: CapabilitiesV104Flags::AVC_THIN_CLIENT | CapabilitiesV104Flags::SMALL_CACHE,
                },
                CapabilitySet::V10_5 {
                    flags: CapabilitiesV104Flags::AVC_DISABLED | CapabilitiesV104Flags::SMALL_CACHE,
                },
            ),
            (
                CapabilitySet::V10_6 {
                    flags: CapabilitiesV104Flags::AVC_DISABLED
                        | CapabilitiesV104Flags::AVC_THIN_CLIENT
                        | CapabilitiesV104Flags::SMALL_CACHE,
                },
                CapabilitySet::V10_6 {
                    flags: CapabilitiesV104Flags::AVC_THIN_CLIENT | CapabilitiesV104Flags::SMALL_CACHE,
                },
                CapabilitySet::V10_6 {
                    flags: CapabilitiesV104Flags::AVC_DISABLED | CapabilitiesV104Flags::SMALL_CACHE,
                },
            ),
            (
                CapabilitySet::V10_6Err {
                    flags: CapabilitiesV104Flags::AVC_DISABLED
                        | CapabilitiesV104Flags::AVC_THIN_CLIENT
                        | CapabilitiesV104Flags::SMALL_CACHE,
                },
                CapabilitySet::V10_6Err {
                    flags: CapabilitiesV104Flags::AVC_THIN_CLIENT | CapabilitiesV104Flags::SMALL_CACHE,
                },
                CapabilitySet::V10_6Err {
                    flags: CapabilitiesV104Flags::AVC_DISABLED | CapabilitiesV104Flags::SMALL_CACHE,
                },
            ),
            (
                CapabilitySet::V10_7 {
                    flags: CapabilitiesV107Flags::AVC_DISABLED
                        | CapabilitiesV107Flags::AVC_THIN_CLIENT
                        | CapabilitiesV107Flags::SMALL_CACHE,
                },
                CapabilitySet::V10_7 {
                    flags: CapabilitiesV107Flags::AVC_THIN_CLIENT | CapabilitiesV107Flags::SMALL_CACHE,
                },
                CapabilitySet::V10_7 {
                    flags: CapabilitiesV107Flags::AVC_DISABLED | CapabilitiesV107Flags::SMALL_CACHE,
                },
            ),
        ];

        for (client, server, expected) in cases {
            assert_eq!(sanitize_capabilities_for_confirm(client.clone()), expected);
            assert_eq!(negotiate_capabilities(&[client], &[server]), Some(expected));
        }
    }
}

#[cfg(test)]
mod queue_depth_tests {
    use core::time::Duration;

    use super::{CLIENT_QUEUE_BACKOFF, CLIENT_QUEUE_DEPTH_STALE_AFTER, FrameTracker, Instant, Timestamp};

    const T0: Timestamp = Timestamp {
        milliseconds: 0,
        seconds: 0,
        minutes: 0,
        hours: 0,
    };

    /// A client backlog above the cut-off stops the server sending — but only
    /// for as long as that reading still describes the present.
    ///
    /// Regression (deadlock): `client_queue_depth` is refreshed only by an
    /// RDPGFX_FRAME_ACKNOWLEDGE_PDU, and an ack only ever answers a frame we
    /// sent. So a depth latched at or above the cut-off blocked every send,
    /// which stopped every ack, which meant the value could never come back
    /// down. The session froze on its last frame with no way out.
    #[test]
    fn a_stale_client_queue_depth_stops_gating_sends() {
        let mut tracker = FrameTracker::new();
        tracker.acknowledge(0, CLIENT_QUEUE_BACKOFF + 1);
        assert!(
            tracker.should_backpressure(),
            "a fresh over-cut-off depth must hold frames back"
        );
        assert_eq!(tracker.fresh_client_queue_depth(), Some(CLIENT_QUEUE_BACKOFF + 1));

        // Age the sample past its shelf life without sleeping.
        tracker.client_queue_depth_at = Instant::now().checked_sub(CLIENT_QUEUE_DEPTH_STALE_AFTER);
        assert!(
            !tracker.should_backpressure(),
            "an expired depth must not keep blocking — only a probe frame can refresh it"
        );
        assert_eq!(
            tracker.fresh_client_queue_depth(),
            None,
            "an expired sample is not a measurement"
        );
    }

    /// Zero is a measurement, not a missing one: MS-RDPEGFX 3.2.5.13 scopes
    /// throttling to `queueDepth` in 1..=0xFFFFFFFE, so a client reporting an
    /// empty decode queue must be distinguishable from having said nothing.
    #[test]
    fn a_zero_depth_is_a_real_measurement() {
        let mut tracker = FrameTracker::new();
        assert_eq!(
            tracker.fresh_client_queue_depth(),
            None,
            "before the first ack there is no measurement"
        );
        tracker.acknowledge(0, 0);
        assert_eq!(tracker.fresh_client_queue_depth(), Some(0));
        assert!(!tracker.should_backpressure());
    }

    /// MS-RDPEGFX 2.2.2.13 counts the client's backlog in bytes: a large
    /// frame in flight holds the next one back; a single frame always goes.
    ///
    /// Regression: only frames were counted, so three 15 MB repaints could be
    /// in flight at once.
    #[test]
    fn a_large_frame_in_flight_holds_the_next() {
        let mut tracker = FrameTracker::new();
        tracker.acknowledge(0, 0);
        assert!(!tracker.should_backpressure(), "nothing in flight");

        let frame = tracker.begin_frame(T0);
        tracker.set_frame_size(frame, super::MAX_BYTES_IN_FLIGHT);
        assert!(tracker.should_backpressure());

        tracker.acknowledge(frame, 0);
        assert!(!tracker.should_backpressure());
    }

    /// MS-RDPEGFX 3.2.5.13: with frames unacknowledged the server "MUST expect"
    /// further acknowledgements, so a high queue depth keeps holding sending
    /// back however old it is; only with nothing in flight does it expire.
    #[test]
    fn a_high_depth_holds_while_frames_are_in_flight() {
        let mut tracker = FrameTracker::new();
        let first = tracker.begin_frame(T0);
        tracker.begin_frame(T0);
        tracker.acknowledge(first, CLIENT_QUEUE_BACKOFF);
        tracker.client_queue_depth_at =
            Some(Instant::now() - CLIENT_QUEUE_DEPTH_STALE_AFTER - Duration::from_millis(1));
        assert!(tracker.should_backpressure(), "a frame is still in flight");

        tracker.unacknowledged.clear();
        assert!(!tracker.should_backpressure(), "nothing in flight: the next frame probes");
    }

    /// Per MS-RDPEGFX 3.2.5.13 an ack removes exactly the frame id it names:
    /// confirmations are per-frame, not cumulative. A later frame's ack
    /// says nothing about an earlier one — the display layer's debt may only
    /// be settled by its own carrier's ack.
    #[test]
    fn an_ack_confirms_exactly_the_frame_it_names() {
        let mut tracker = FrameTracker::new();
        let first = tracker.begin_frame(T0);
        let second = tracker.begin_frame(T0);
        assert!(tracker.is_unacked(first) && tracker.is_unacked(second), "sent is not confirmed");

        tracker.acknowledge(second, 0);
        assert!(!tracker.is_unacked(second), "the named frame is confirmed");
        assert!(
            tracker.is_unacked(first),
            "a later ack must NOT settle an earlier frame"
        );
    }

    /// MS-RDPEGFX 3.2.5.13: suspension clears the Unacknowledged Frames
    /// element — the server must assume the client keeps up from now on.
    #[test]
    fn suspending_acks_clears_every_unacknowledged_frame() {
        let mut tracker = FrameTracker::new();
        let frame = tracker.begin_frame(T0);
        let second = tracker.begin_frame(T0);
        tracker.acknowledge(second, super::SUSPEND_FRAME_ACK_QUEUE_DEPTH);
        assert!(tracker.acks_suspended());
        assert!(!tracker.is_unacked(frame), "the list is cleared on suspension");
        assert!(tracker.oldest_unacked_age().is_none(), "nothing is tracked while suspended");
    }

    /// A new client (or ResetGraphics) starts from a blank ledger: nothing
    /// from the previous connection may read as unconfirmed.
    #[test]
    fn clearing_the_tracker_forgets_every_frame() {
        let mut tracker = FrameTracker::new();
        let frame = tracker.begin_frame(T0);
        assert!(tracker.is_unacked(frame));

        tracker.clear();
        assert!(!tracker.is_unacked(frame));
        assert!(!tracker.acks_suspended());
    }

    /// A mid-session resize deletes every surface: outstanding frames can
    /// never be acked, but the client's SUSPEND choice outlives the resize.
    /// Forgetting frames must NOT reset the acknowledgment mode — a server
    /// that starts tracking again for a suspended client pins backpressure
    /// on after max_in_flight frames, freezing the picture for good.
    #[test]
    fn forgetting_frames_keeps_the_suspend_mode() {
        let mut tracker = FrameTracker::new();
        let frame = tracker.begin_frame(T0);
        tracker.acknowledge(frame, super::SUSPEND_FRAME_ACK_QUEUE_DEPTH);
        assert!(tracker.acks_suspended());

        tracker.forget_frames();
        assert!(tracker.acks_suspended(), "the client's opt-out survives a resize");
        assert!(tracker.oldest_unacked_age().is_none());
    }

    /// The stale-ack watchdog judges a carrier by ITS OWN age — one frame
    /// the client never confirmed must not condemn every later carrier —
    /// and retires the stale frames so backpressure can release.
    #[test]
    fn frame_age_is_per_frame_and_expiry_retires_only_the_stale() {
        let mut tracker = FrameTracker::new();
        let old = tracker.begin_frame(T0);
        // Age the first frame artificially past the watchdog horizon.
        if let Some(info) = tracker.unacknowledged.get_mut(&old) {
            info.sent_at = Instant::now() - Duration::from_secs(10);
        }
        let fresh = tracker.begin_frame(T0);

        assert!(tracker.frame_age(old).is_some_and(|age| age >= Duration::from_secs(10)));
        assert!(tracker.frame_age(fresh).is_some_and(|age| age < Duration::from_secs(1)));
        assert!(tracker.frame_age(9999).is_none(), "an acked/unknown id has no age");

        let retired = tracker.expire_older_than(Duration::from_secs(5));
        assert_eq!(retired, 1);
        assert!(!tracker.is_unacked(old), "the stale frame is retired");
        assert!(tracker.is_unacked(fresh), "the fresh frame stays tracked");
    }

    /// A client that suspended acknowledgements reports no depth at all —
    /// MS-RDPEGFX 3.2.5.13: the server "MUST NOT wait or block on
    /// unacknowledged frames" in that mode.
    #[test]
    fn suspended_acknowledgements_report_no_depth() {
        let mut tracker = FrameTracker::new();
        tracker.acknowledge(0, super::SUSPEND_FRAME_ACK_QUEUE_DEPTH);
        assert_eq!(tracker.fresh_client_queue_depth(), None);
        assert!(!tracker.should_backpressure());
    }

    /// MS-RDPEGFX 3.2.5.13: on SUSPEND_FRAME_ACKNOWLEDGEMENT the server MUST
    /// clear the Unacknowledged Frames ADM element and MUST NOT wait on
    /// unacknowledged frames.
    ///
    /// Regression: the list was not cleared and every frame sent while
    /// suspended was still added to it. It grew for the whole suspension, and
    /// once the client resumed acknowledging, the in-flight count stayed above
    /// the window forever — frames the client was never asked to acknowledge
    /// held the display back.
    #[test]
    fn a_suspension_clears_the_list_and_a_resume_starts_from_nothing() {
        let timestamp = super::Timestamp {
            milliseconds: 0,
            seconds: 0,
            minutes: 0,
            hours: 0,
        };
        let mut tracker = FrameTracker::new();
        tracker.set_max_in_flight(2);
        let first = tracker.begin_frame(timestamp);
        let _second = tracker.begin_frame(timestamp);
        assert!(tracker.should_backpressure(), "two frames fill a window of two");

        tracker.acknowledge(first, super::SUSPEND_FRAME_ACK_QUEUE_DEPTH);
        assert_eq!(tracker.in_flight(), 0, "a suspension clears the list");

        for _ in 0..100 {
            tracker.begin_frame(timestamp);
        }
        assert_eq!(tracker.in_flight(), 0, "nothing is tracked while suspended");
        assert!(!tracker.should_backpressure());

        // The client resumes by acknowledging a frame sent while suspended.
        let sent_while_suspended = tracker.next_frame_id.wrapping_sub(1);
        assert!(tracker.acknowledge(sent_while_suspended, 0).is_none());
        assert!(tracker.was_untracked(sent_while_suspended), "expected, not a violation");
        assert!(!tracker.should_backpressure());

        let after_resume = tracker.begin_frame(timestamp);
        assert_eq!(tracker.in_flight(), 1, "tracking resumes with the next frame");
        assert!(!tracker.was_untracked(after_resume));
        assert!(tracker.acknowledge(after_resume, 0).is_some());
        assert_eq!(tracker.in_flight(), 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pdu::{CapabilityVersion, RawCapabilitySet};

    struct DefaultsHandler;

    impl GraphicsPipelineHandler for DefaultsHandler {
        fn capabilities_advertise(&mut self, _pdu: &CapabilitiesAdvertisePdu) {}
        fn on_ready(&mut self, _negotiated: &CapabilitySet) {}
    }

    /// Negotiation matches exact versions, so the default ladder must declare
    /// every version this build can interpret: a client advertising only a
    /// mid-tier V10 variant previously fell through every rung and lost the
    /// channel.
    #[test]
    fn mid_tier_only_client_negotiates_its_version() {
        let server_caps = DefaultsHandler.preferred_capabilities();
        let client_caps = [CapabilitySet::V10_6 {
            flags: CapabilitiesV104Flags::empty(),
        }];

        let negotiated = negotiate_capabilities(&client_caps, &server_caps).expect("V10.6-only client negotiates");

        assert!(matches!(negotiated, CapabilitySet::V10_6 { .. }));
        assert!(CodecCapabilities::from_capability_set(&negotiated).avc444);
    }

    #[test]
    fn higher_mid_tier_wins_when_client_advertises_several() {
        let server_caps = DefaultsHandler.preferred_capabilities();
        let client_caps = [
            CapabilitySet::V10_3 {
                flags: CapabilitiesV103Flags::empty(),
            },
            CapabilitySet::V10_6 {
                flags: CapabilitiesV104Flags::empty(),
            },
        ];

        let negotiated = negotiate_capabilities(&client_caps, &server_caps).expect("negotiates");

        assert!(matches!(negotiated, CapabilitySet::V10_6 { .. }));
    }

    /// A V10.6 client advertising capabilities, as a raw PDU.
    fn v10_6_advertise() -> CapabilitiesAdvertisePdu {
        CapabilitiesAdvertisePdu(vec![RawCapabilitySet::new(
            CapabilityVersion::V10_6,
            0u32.to_le_bytes().to_vec(),
        )])
    }

    /// MS-RDPEGFX 3.2.5.18: after a mid-session CapsAdvertise the client
    /// "has disregarded all the messages sent by the server prior to
    /// RDPGFX_CAPS_CONFIRM_PDU". Output drained before it and shipped by
    /// another thread can still reach the wire after the new confirm; its
    /// generation is how the caller recognises it.
    ///
    /// Regression: such output was written after the confirm and addressed
    /// surfaces the client no longer had (protocol error 0xD06).
    #[test]
    fn a_reset_or_a_close_starts_a_new_generation() {
        let mut server = GraphicsPipelineServer::new(Box::new(DefaultsHandler));
        let first = server.generation();

        server.handle_capabilities_advertise(v10_6_advertise());
        assert_eq!(server.generation(), first, "the initial negotiation voids nothing");

        server.handle_capabilities_advertise(v10_6_advertise());
        let after_reset = server.generation();
        assert_ne!(after_reset, first, "a re-advertise voids everything drained before it");

        server.close(0);
        assert_ne!(
            server.generation(),
            after_reset,
            "a closed channel takes no more output"
        );

        let next_connection = GraphicsPipelineServer::new(Box::new(DefaultsHandler));
        assert!(
            ![first, after_reset, server.generation()].contains(&next_connection.generation()),
            "output of an earlier connection must not pass as current on the next"
        );
    }

    /// MS-RDPEGFX 3.2.5.18: a CapsAdvertise received again mid-session (with
    /// V10.3 or later confirmed) means the client has disregarded everything
    /// sent before the confirm. The server must resend CapsConfirm AND reset
    /// to the initial state.
    ///
    /// Regression: the server used to reply with CapsConfirm and keep its
    /// surfaces and frame tracker. Frames then addressed a surface the client
    /// no longer had, `in_flight` never drained, and mstsc dropped the
    /// connection within ~70 ms.
    #[test]
    fn mid_session_caps_advertise_resets_pipeline_state() {
        let mut server = GraphicsPipelineServer::new(Box::new(DefaultsHandler));

        // Initial negotiation, then a surface with a frame in flight.
        server.handle_capabilities_advertise(v10_6_advertise());
        server.set_output_dimensions(1920, 1080);
        let surface_id = server.create_surface(1920, 1080).expect("surface created");
        assert_eq!(surface_id, 0);
        server.send_clearcodec_frame(
            surface_id,
            ExclusiveRectangle {
                left: 0,
                top: 0,
                right: 16,
                bottom: 16,
            },
            vec![0u8; 8],
            0,
        );
        assert!(server.get_surface(surface_id).is_some());
        assert!(server.frames.in_flight() > 0, "a frame must be in flight");
        server.output_queue.clear();

        // Mid-session re-advertise.
        server.handle_capabilities_advertise(v10_6_advertise());

        assert!(
            server.get_surface(surface_id).is_none(),
            "surfaces must be dropped: the client already discarded them"
        );
        assert_eq!(
            server.frames.in_flight(),
            0,
            "unacknowledged frames must be cleared, else backpressure wedges forever"
        );

        let queued: Vec<_> = server.output_queue.drain(..).collect();
        assert!(
            matches!(queued.first(), Some(GfxPdu::CapabilitiesConfirm(_))),
            "CapsConfirm must be the first PDU after the reset, got {:?}",
            queued.first()
        );
        assert!(
            !queued.iter().any(|pdu| matches!(pdu, GfxPdu::DeleteSurface(_))),
            "a stray DeleteSurface for a surface the client dropped is a protocol violation"
        );

        // The rebuild must start from ResetGraphics and surface id 0 again.
        server.set_output_dimensions(1920, 1080);
        let rebuilt = server.create_surface(1920, 1080).expect("surface re-created");
        assert_eq!(rebuilt, 0, "surface ids restart from 0, as on a fresh channel");

        let queued: Vec<_> = server.output_queue.drain(..).collect();
        let reset_at = queued
            .iter()
            .position(|pdu| matches!(pdu, GfxPdu::ResetGraphics(_)))
            .expect("ResetGraphics must be re-sent before the new surface");
        let create_at = queued
            .iter()
            .position(|pdu| matches!(pdu, GfxPdu::CreateSurface(_)))
            .expect("CreateSurface queued");
        assert!(reset_at < create_at, "ResetGraphics must precede CreateSurface");
    }

    fn reset_graphics_in(server: &mut GraphicsPipelineServer) -> ResetGraphicsPdu {
        server
            .output_queue
            .drain(..)
            .find_map(|pdu| match pdu {
                GfxPdu::ResetGraphics(reset) => Some(reset),
                _ => None,
            })
            .expect("ResetGraphics queued")
    }

    /// RDPGFX_RESET_GRAPHICS_PDU carries the session's monitor layout
    /// (MS-RDPEGFX 2.2.2.14) as TS_MONITOR_DEF entries, whose right and bottom
    /// bounds are inclusive (MS-RDPBCGR 2.2.1.3.6.1).
    ///
    /// Regression: the first ResetGraphics described a monitor one pixel wider
    /// and taller than the desktop (right = width, bottom = height), and one
    /// sent for a mid-session resize carried no monitor at all.
    #[test]
    fn reset_graphics_describes_the_desktop_with_inclusive_bounds() {
        let primary = |width: i32, height: i32| Monitor {
            left: 0,
            top: 0,
            right: width - 1,
            bottom: height - 1,
            flags: MonitorFlags::PRIMARY,
        };
        let mut server = GraphicsPipelineServer::new(Box::new(DefaultsHandler));
        server.handle_capabilities_advertise(v10_6_advertise());
        server.set_output_dimensions(1920, 1080);
        server.create_surface(1920, 1080).expect("surface created");

        let first = reset_graphics_in(&mut server);
        assert_eq!(first.monitors, vec![primary(1920, 1080)]);

        server.resize(2560, 1440);
        let resized = reset_graphics_in(&mut server);
        assert_eq!((resized.width, resized.height), (2560, 1440));
        assert_eq!(resized.monitors, vec![primary(2560, 1440)]);
        assert_eq!(
            GfxPdu::ResetGraphics(resized).size(),
            340,
            "MS-RDPEGFX 2.2.2.14: the PDU is always 340 bytes"
        );
    }

    /// MS-RDPEGFX 3.2.5.18: the server "MUST respond by sending the
    /// RDPGFX_CAPS_CONFIRM_PDU". One set that does not parse must not cost the
    /// answer to the others.
    ///
    /// Regression: negotiation stopped at the first malformed set, and the
    /// client waited for a confirm that never came.
    #[test]
    fn a_malformed_capability_set_is_skipped() {
        let mut server = GraphicsPipelineServer::new(Box::new(DefaultsHandler));

        server.handle_capabilities_advertise(CapabilitiesAdvertisePdu(vec![
            // V10.6 carries 4 bytes of flags; none here.
            RawCapabilitySet::new(CapabilityVersion::V10_6, Vec::new()),
            RawCapabilitySet::new(CapabilityVersion::V8, 0u32.to_le_bytes().to_vec()),
        ]));

        let queued: Vec<_> = server.output_queue.drain(..).collect();
        assert!(
            matches!(queued.as_slice(), [GfxPdu::CapabilitiesConfirm(_)]),
            "{queued:?}"
        );
        assert!(!server.close_requested());
    }

    /// MS-RDPEGFX 3.2.5.19: when none of the advertised sets is supported,
    /// the server "SHOULD close the dynamic virtual channel".
    ///
    /// Regression: the server confirmed the client's highest version anyway,
    /// or V8 when it had parsed nothing, a version the client never offered.
    #[test]
    fn no_supported_capability_set_closes_the_channel() {
        let mut server = GraphicsPipelineServer::new(Box::new(DefaultsHandler));

        server.handle_capabilities_advertise(CapabilitiesAdvertisePdu(vec![RawCapabilitySet::new(
            CapabilityVersion(0x00FF_0000),
            0u32.to_le_bytes().to_vec(),
        )]));

        assert!(server.output_queue.is_empty(), "no confirm");
        assert!(server.close_requested());
    }

    #[test]
    fn every_declared_version_negotiates_as_sole_client_cap() {
        let server_caps = DefaultsHandler.preferred_capabilities();

        for cap in &server_caps {
            let client_caps = [cap.clone()];
            let negotiated = negotiate_capabilities(&client_caps, &server_caps)
                .unwrap_or_else(|| panic!("ladder entry failed to negotiate: {cap:?}"));
            assert_eq!(
                core::mem::discriminant(&negotiated),
                core::mem::discriminant(cap),
                "negotiated a different version than the sole client cap"
            );
        }
    }
}
