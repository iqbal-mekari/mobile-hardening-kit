class TransportResponse {
  const TransportResponse({
    required this.status,
    required this.body,
    this.cancelled = false,
  });

  final int status;
  final Map<String, Object?> body;
  final bool cancelled;
}

abstract interface class DashboardTransport {
  Future<TransportResponse> request(
    String method,
    String path,
    String? jsonBody,
    String? csrfToken,
  );
  Future<TransportResponse> upload(
    String? csrfToken, {
    List<String> selectedAPKs = const [],
  });
  void releaseUpload();
  Future<Map<String, Object?>> bootstrap(String secret);
  void eraseBootstrapFragment();
  void downloadReport(String filename, String content);
}
