import 'api_transport.dart';

DashboardTransport createTransport() => _UnsupportedTransport();

class _UnsupportedTransport implements DashboardTransport {
  Never _unavailable() => throw UnsupportedError(
    'Bulwark dashboard transport is available only in a web browser.',
  );

  @override
  Future<TransportResponse> request(
    String method,
    String path,
    String? jsonBody,
    String? csrfToken,
  ) async => _unavailable();

  @override
  Future<TransportResponse> upload(
    String? csrfToken, {
    List<String> selectedAPKs = const [],
  }) async => _unavailable();
  @override
  void releaseUpload() {}

  @override
  Future<Map<String, Object?>> bootstrap(String secret) async => _unavailable();

  @override
  void eraseBootstrapFragment() => _unavailable();

  @override
  void downloadReport(String filename, String content) => _unavailable();
}
