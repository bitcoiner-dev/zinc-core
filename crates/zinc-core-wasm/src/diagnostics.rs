//! WASM local benchmark sink bridging `zinc_core::startup_diagnostics` to
//! `globalThis.__zincStartupDiagnostic`.

#[cfg(target_arch = "wasm32")]
fn js_sink() -> Option<js_sys::Function> {
    use wasm_bindgen::JsCast;
    js_sys::Reflect::get(&js_sys::global(), &"__zincStartupDiagnostic".into())
        .ok()?
        .dyn_into::<js_sys::Function>()
        .ok()
}

#[cfg(target_arch = "wasm32")]
fn is_active() -> bool {
    js_sink().is_some()
}

#[cfg(target_arch = "wasm32")]
fn now_ms() -> f64 {
    js_sys::Date::now()
}

#[cfg(target_arch = "wasm32")]
fn emit(entry: &zinc_core::startup_diagnostics::DiagnosticEntry) {
    if let (Some(sink), Ok(value)) = (js_sink(), serde_wasm_bindgen::to_value(entry)) {
        // Exceptions from the explicit diagnostic callback cannot affect sync.
        let _ = sink.call1(&wasm_bindgen::JsValue::UNDEFINED, &value);
    }
}

/// Register the JS diagnostic bridge once during WASM initialization.
pub(crate) fn install() {
    #[cfg(target_arch = "wasm32")]
    zinc_core::startup_diagnostics::set_sink(zinc_core::startup_diagnostics::DiagnosticSink {
        is_active,
        now_ms,
        emit,
    });
}
