import SwiftUI
import UIKit

private final class HTTPSOnlyRedirectDelegate: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        guard let url = request.url,
              let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.scheme?.lowercased() == "https",
              let host = components.host, !host.isEmpty,
              components.user == nil,
              components.password == nil else {
            completionHandler(nil)
            return
        }
        completionHandler(request)
    }
}

actor FaviconLoader {
    static let shared = FaviconLoader()

    private static let maxIconBytes = 256 * 1024

    private let session: URLSession
    private let cache = NSCache<NSURL, UIImage>()
    private var failedURLs = Set<URL>()
    private var inFlight: [URL: Task<UIImage?, Never>] = [:]

    private init() {
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.httpCookieAcceptPolicy = .never
        config.urlCache = nil
        config.urlCredentialStorage = nil
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.timeoutIntervalForRequest = 6
        config.timeoutIntervalForResource = 8
        self.session = URLSession(configuration: config, delegate: HTTPSOnlyRedirectDelegate(), delegateQueue: nil)
        self.cache.countLimit = 250
    }

    func clearFailures() {
        failedURLs.removeAll()
    }

    func load(iconURL: URL?, pageURL: URL) async -> UIImage? {
        let candidates = candidateURLs(iconURL: iconURL, pageURL: pageURL)
        for url in candidates {
            if let image = await fetchSingle(url: url) {
                return image
            }
        }
        return nil
    }

    private func candidateURLs(iconURL: URL?, pageURL: URL) -> [URL] {
        var result: [URL] = []
        if let iconURL, isSafeHTTPS(iconURL) {
            result.append(iconURL)
        }
        if let fallback = fallbackFaviconURL(for: pageURL), !result.contains(fallback) {
            result.append(fallback)
        }
        return result
    }

    private func fallbackFaviconURL(for pageURL: URL) -> URL? {
        guard let components = URLComponents(url: pageURL, resolvingAgainstBaseURL: false),
              components.scheme?.lowercased() == "https",
              let host = components.host, !host.isEmpty,
              components.user == nil,
              components.password == nil else {
            return nil
        }
        var favicon = URLComponents()
        favicon.scheme = "https"
        favicon.host = host
        favicon.port = components.port
        favicon.path = "/favicon.ico"
        return favicon.url
    }

    private func isSafeHTTPS(_ url: URL) -> Bool {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.scheme?.lowercased() == "https",
              let host = components.host, !host.isEmpty,
              components.user == nil,
              components.password == nil else {
            return false
        }
        return true
    }

    private func fetchSingle(url: URL) async -> UIImage? {
        if let cached = cache.object(forKey: url as NSURL) {
            return cached
        }
        if failedURLs.contains(url) {
            return nil
        }
        if let existingTask = inFlight[url] {
            return await existingTask.value
        }

        let task = Task<UIImage?, Never> { [session] in
            var request = URLRequest(url: url)
            request.httpMethod = "GET"
            request.setValue("image/*", forHTTPHeaderField: "Accept")

            do {
                let (data, response) = try await session.data(for: request)
                guard let http = response as? HTTPURLResponse,
                      (200...299).contains(http.statusCode),
                      !data.isEmpty,
                      data.count <= Self.maxIconBytes else {
                    return nil
                }
                return UIImage(data: data)
            } catch {
                return nil
            }
        }

        inFlight[url] = task
        let image = await task.value
        inFlight[url] = nil

        if let image {
            cache.setObject(image, forKey: url as NSURL)
        } else {
            failedURLs.insert(url)
        }
        return image
    }
}

struct FaviconView: View {
    let iconURL: URL?
    let pageURL: URL

    @State private var image: UIImage?

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 6, style: .continuous)
                .fill(Color(.secondarySystemFill))

            if let image {
                Image(uiImage: image)
                    .resizable()
                    .interpolation(.high)
                    .scaledToFit()
                    .frame(width: 18, height: 18)
                    .clipShape(RoundedRectangle(cornerRadius: 4, style: .continuous))
            } else {
                Image(systemName: "globe")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(.secondary)
            }
        }
        .frame(width: 26, height: 26)
        .task(id: taskID) {
            image = await FaviconLoader.shared.load(iconURL: iconURL, pageURL: pageURL)
        }
    }

    private var taskID: String {
        "\(iconURL?.absoluteString ?? "")|\(pageURL.host ?? "")"
    }
}
