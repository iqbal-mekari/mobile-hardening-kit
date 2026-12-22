import 'dart:convert';
import 'dart:js_interop';

import 'api_models.dart';
import 'api_transport.dart';

@JS('bulwarkFetch')
external JSPromise<JSAny?> _fetch(
  String method,
  String path,
  String? body,
  JSAny? bytes,
  String? filename,
  String? csrf,
);

@JS('bulwarkBootstrap')
external JSPromise<JSAny?> _bootstrap(String secret);

@JS('bulwarkUpload')
external JSPromise<JSAny?> _upload(String? csrf, String? selected);

@JS('bulwarkReleaseUpload')
external void _releaseUpload();

@JS('bulwarkEraseFragment')
external void _eraseFragment();

@JS('bulwarkDownload')
external void _download(String filename, String content);

DashboardTransport createTransport() => _WebTransport();

class _WebTransport implements DashboardTransport {
  Map<String, Object?> _map(JSAny? value) => WireObject(value.dartify()).values;

  TransportResponse _response(JSAny? value) {
    final response = WireObject(_map(value), 'transport response');
    return TransportResponse(
      status: response.integer('status'),
      body: response.object('body').values,
      cancelled: response.boolean('cancelled', optional: true),
    );
  }

  @override
  Future<TransportResponse> request(
    String method,
    String path,
    String? jsonBody,
    String? csrfToken,
  ) async => _response(
    await _fetch(method, path, jsonBody, null, null, csrfToken).toDart,
  );

  @override
  Future<TransportResponse> upload(
    String? csrfToken, {
    List<String> selectedAPKs = const [],
  }) async => _response(
    await _upload(
      csrfToken,
      selectedAPKs.isEmpty ? null : jsonEncode(selectedAPKs),
    ).toDart,
  );

  @override
  void releaseUpload() => _releaseUpload();

  @override
  Future<Map<String, Object?>> bootstrap(String secret) async =>
      _map(await _bootstrap(secret).toDart);

  @override
  void eraseBootstrapFragment() => _eraseFragment();

  @override
  void downloadReport(String filename, String content) =>
      _download(filename, content);
}
