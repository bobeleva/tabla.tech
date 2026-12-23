// The text of a PDF or a picture, with what macOS has: PDFKit for a text layer, Vision where there is none.
// Prints the pieces as texts.py keeps them: [{"at": {"page": 1}, "how": "text", "text": "…"}]
//     mac_read FILE LANGUAGE…     the languages as Vision names them, the most frequent first: ar-SA en-US
// With no language it reads text layers only, and a page without one is "unread".
import AppKit
import Foundation
import PDFKit
import Vision

let many = 25  // as in texts.py: fewer letters on a page, and it is read as a picture; a Chinese character counts for two

let languages = Array(CommandLine.arguments.dropFirst(2))

struct Line { var box: CGRect; var text: String; var sure: Float }

func read(_ image: CGImage, _ first: String) -> [Line] {
    let request = VNRecognizeTextRequest()
    request.recognitionLevel = .accurate
    request.recognitionLanguages = [first] + languages.filter { $0 != first }
    request.usesLanguageCorrection = false  // what stands there, not what it should have been
    do { try VNImageRequestHandler(cgImage: image).perform([request]) } catch { return [] }
    return (request.results ?? []).compactMap { seen in seen.topCandidates(1).first.map { Line(box: seen.boundingBox, text: $0.string, sure: $0.confidence) } }
}

// Vision reads a picture by the script of the language named first: with English first, a line of Arabic is not
// there at all and Chinese comes out as noise. So Arabic and Chinese each get a reading of their own, the rest get
// one together, and of each line the surest reading stays.
func seen(_ image: CGImage) -> String {
    let own = languages.filter { $0.hasPrefix("ar") || $0.hasPrefix("zh") }
    let firsts = own + languages.filter { !own.contains($0) }.prefix(1)
    let readings = firsts.map { read(image, $0) }
    let sum = { (lines: [Line]) in lines.reduce(0) { $0 + $1.sure * Float($1.text.count) } }
    guard let best = readings.indices.max(by: { sum(readings[$0]) < sum(readings[$1]) }) else { return "" }
    var lines = readings[best]
    for (n, reading) in readings.enumerated() where n != best {
        for line in reading {
            let area = line.box.width * line.box.height
            if let same = lines.firstIndex(where: { let both = $0.box.intersection(line.box); return !both.isNull && both.width * both.height > area / 2 }) {
                if line.sure > lines[same].sure { lines[same] = line }
            } else if line.sure >= 0.5 {
                lines.insert(line, at: lines.firstIndex { $0.box.midY < line.box.midY } ?? lines.count)  // Vision counts from the bottom
            }
        }
    }
    return lines.map { $0.text }.joined(separator: "\n")
}

func picture(_ page: PDFPage) -> CGImage? {
    let box = page.bounds(for: .mediaBox)
    let size = NSSize(width: box.width * 3, height: box.height * 3)
    var frame = NSRect(origin: .zero, size: size)
    return page.thumbnail(of: size, for: .mediaBox).cgImage(forProposedRect: &frame, context: nil, hints: nil)
}

let url = URL(fileURLWithPath: CommandLine.arguments[1])
var pieces: [[String: Any]] = []
if url.pathExtension.lowercased() == "pdf" {
    guard let document = PDFDocument(url: url) else { exit(1) }
    for n in 0..<document.pageCount {
        guard let page = document.page(at: n) else { continue }
        var (text, how) = (page.string ?? "", "text")
        if text.unicodeScalars.reduce(0, { $0 + ($1.properties.isWhitespace ? 0 : $1.properties.isIdeographic ? 2 : 1) }) < many {
            if languages.isEmpty {
                how = "unread"
            } else if let image = picture(page), case let read = seen(image), !read.isEmpty {
                (text, how) = (read, "ocr")
            }
        }
        pieces.append(["at": ["page": n + 1], "how": how, "text": text])
    }
} else {
    guard let source = CGImageSourceCreateWithURL(url as CFURL, nil), let image = CGImageSourceCreateImageAtIndex(source, 0, nil) else { exit(1) }
    pieces.append(["at": [String: Any](), "how": "ocr", "text": seen(image)])
}
FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: pieces))
