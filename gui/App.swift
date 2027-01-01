import SwiftUI

struct Palette: View {
  @EnvironmentObject var store: Store
  @LocalState var query = ""
  @LocalState var index = 0
  var matches: [String] {
    (Page.allCases.map(\.title) + Tool.allCases.map(\.title) + ["Actualiser"]).filter {
      query.isEmpty || $0.localizedCaseInsensitiveContains(query)
    }
  }
  func select(_ title: String) {
    store.palette = false
    if let page = Page.allCases.first(where: { $0.title == title }) {
      store.page = page
    } else if let tool = Tool.allCases.first(where: { $0.title == title }) {
      store.afterPalette = WorkspaceAction(tool)
    } else {
      store.refreshVisible(manual: true)
    }
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      Field(placeholder: "Rechercher une page ou une commande", query: $query, autofocus: true)
        .onSubmit { if matches.indices.contains(index) { select(matches[index]) } }.onChange(
          of: query
        ) { index = 0 }
      if matches.isEmpty { Text("Aucun résultat").secondary() }
      ScrollViewReader { proxy in
        ScrollView {
          VStack(spacing: 3) {
            ForEach(Array(matches.enumerated()), id: \.element) { i, title in
              let page = Page.allCases.first { $0.title == title }
              Button {
                select(title)
              } label: {
                HStack {
                  Image(
                    systemName: page?.icon
                      ?? (title == "Actualiser" ? "arrow.clockwise" : "terminal")
                  ).frame(width: 22)
                  Text(title)
                  Spacer()
                  if index == i { Image(systemName: "return") }
                }
              }.buttonStyle(SignatureButton(kind: i == index ? .selected : .nav)).id(i)
            }
          }
        }.frame(maxHeight: 350).onChange(of: index) { proxy.scrollTo(index) }
      }
      Text("↑ ↓  Sélectionner     ↩  Ouvrir     Échap  Fermer").secondary()
    }.padding(16).background(Ink.card).frame(width: 470)
      .onKeyPress(.downArrow) {
        index = min(max(0, matches.count - 1), index + 1)
        return .handled
      }
      .onKeyPress(.upArrow) {
        index = max(0, index - 1)
        return .handled
      }
      .onExitCommand { store.palette = false }
  }
}
struct Root: View {
  private static let logo = Bundle.main.url(forResource: "EclipseLogo", withExtension: "png")
    .flatMap { NSImage(contentsOf: $0) }
  @EnvironmentObject var store: Store
  @Environment(\.accessibilityReduceMotion) var reduced
  @Environment(\.scenePhase) var phase
  @AppStorage("compact") var compact = false
  @AppStorage("refreshWake") var refreshWake = false
  @LocalState var wakePending = false
  @AppStorage("interval") var interval = 0
  @LocalState var profile = LocalProfile()
  @LocalState var showProfile = false
  @LocalState var profileReady = false
  func rail(_ small: Bool, short: Bool) -> some View {
    VStack(spacing: short ? 2 : 5) {
      if !small {
        Text("Eclipse").font(.system(size: 18, weight: .semibold))
          .frame(maxWidth: .infinity, minHeight: 54, alignment: .leading).padding(.horizontal, 10)
      } else {
        Color.clear.frame(height: 8)
      }
      ForEach(Page.allCases) { page in
        if page == .settings { Rectangle().fill(Ink.edge).frame(height: 1).padding(.vertical, 8) }
        Button {
          store.page = page
        } label: {
          HStack(spacing: 10) {
            Image(systemName: page.icon).font(.system(size: 15)).frame(width: 18)
            if !small {
              Text(page.title)
              Spacer()
            }
          }
          .frame(maxWidth: .infinity, minHeight: short ? 34 : 38)
        }.buttonStyle(SignatureButton(kind: store.page == page ? .selected : .nav)).help(page.title)
          .accessibilityLabel(page.title)
      }
      Spacer(minLength: 0)
      Rectangle().fill(Ink.edge).frame(height: 1)
      Button {
        showProfile = true
      } label: {
        VStack(spacing: 7) {
          if !small, let banner = profile.banner {
            FramedPhoto(photo: banner).frame(width: 162, height: 54).clipShape(
              RoundedRectangle(cornerRadius: 8))
          }
          HStack(spacing: 8) {
            Avatar(profile: profile, side: 32)
            if !small {
              VStack(alignment: .leading, spacing: 3) {
                Text(profile.display).foregroundStyle(Ink.text).lineLimit(1)
                Text("Eclipse " + (store.snapshot?.version ?? "") + " · Aegon").secondary()
                  .lineLimit(1)
              }
              Spacer(minLength: 0)
            }
          }
        }.padding(.vertical, 6)
      }.buttonStyle(SignatureButton(kind: .plain)).disabled(!profileReady).help(
        "Personnaliser mon profil"
      ).accessibilityLabel("Mon profil").padding(.bottom, 6)
    }.padding(.horizontal, 12).frame(width: small ? 68 : 200).background(Ink.rail)
  }
  func toolbar(_ narrow: Bool) -> some View {
    HStack(spacing: 12) {
      Button {
        compact.toggle()
      } label: {
        Image(systemName: "sidebar.left")
      }.buttonStyle(SignatureButton(kind: .plain)).help("Barre latérale").disabled(narrow)
        .keyboardShortcut("s", modifiers: [.command, .control])
      Text("Eclipse   /").foregroundStyle(Ink.muted)
      Text(store.page.title).fontWeight(.medium)
      Spacer()
      Button {
        store.palette = true
      } label: {
        HStack(spacing: 10) {
          Image(systemName: "magnifyingglass")
          Text("Rechercher")
          Text("⌘ K").font(.system(size: 11, design: .monospaced)).padding(4).overlay(
            RoundedRectangle(cornerRadius: 5).stroke(Ink.edge))
        }
      }.buttonStyle(SignatureButton(kind: .nav)).background(
        Ink.card, in: RoundedRectangle(cornerRadius: 8)
      ).keyboardShortcut("k")
      if let logo = Self.logo {
        Image(nsImage: logo)
          .renderingMode(.original).resizable().interpolation(.high).scaledToFit()
          .frame(width: 42, height: 42)
          .accessibilityLabel("Logo Eclipse")
      }
    }.padding(.horizontal, 20).frame(height: 56).overlay(alignment: .bottom) {
      Rectangle().fill(Ink.edge).frame(height: 1)
    }
  }
  var body: some View {
    GeometryReader { outer in
      let narrow = outer.size.width < 900
      HStack(spacing: 0) {
        rail(compact || narrow, short: outer.size.height < 680)
        Rectangle().fill(Ink.edge).frame(width: 1)
        VStack(spacing: 0) {
          toolbar(narrow)
          GeometryReader { g in
            if store.page == .notebooks {
              NotebooksPage().padding(20).transition(.identity)
            } else {
              ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                  HStack {
                    VStack(alignment: .leading, spacing: 6) {
                      Text(store.page.title).font(.system(size: 26, weight: .semibold)).tracking(
                        -0.7)
                      Text(store.page.hint).foregroundStyle(Ink.muted)
                    }
                    Spacer()
                    Button {
                      store.refreshVisible(manual: true)
                    } label: {
                      Label(
                        store.busy
                          ? "Lecture…"
                          : ([.servers, .docker].contains(store.page)
                            ? "Relire les profils" : "Actualiser"),
                        systemImage: "arrow.clockwise")
                    }.disabled(store.busy).keyboardShortcut("r")
                  }.padding(.bottom, 6)
                  if let failure = store.failure, store.page != .security || store.snapshot == nil {
                    Label(failure, systemImage: "exclamationmark.triangle").foregroundStyle(Ink.red)
                      .card()
                  }
                  if let data = store.snapshot {
                    Pages(data: data, width: g.size.width - 48)
                    HStack {
                      if let date = store.visibleDate {
                        Text("Lecture locale à " + date.formatted(date: .omitted, time: .standard))
                      }
                      Spacer()
                      Button {
                        showProfile = true
                      } label: {
                        HStack(spacing: 7) {
                          Avatar(profile: profile, side: 24)
                          Text("Mon profil")
                          Image(systemName: "chevron.right").font(.caption)
                        }
                      }.buttonStyle(SignatureButton(kind: .plain)).disabled(!profileReady)
                    }.secondary()
                  } else if store.busy {
                    ProgressView("Lecture des données locales…").frame(maxWidth: .infinity).padding(
                      40)
                  }
                }.padding(24)
              }.id(store.page).transition(
                reduced ? .identity : .opacity.combined(with: .offset(y: 4)))
            }
          }
        }
      }
    }.background(Ink.bg).foregroundStyle(Ink.text).font(.system(size: 13)).buttonStyle(
      SignatureButton()
    ).tint(Ink.cyan)
      .frame(minWidth: 730, minHeight: 590)
      .animation(reduced ? nil : .easeOut(duration: 0.2), value: store.page)
      .animation(reduced ? nil : .easeOut(duration: 0.21), value: compact)
      .overlay(alignment: .bottom) {
        if let notice = store.notice {
          Label(notice, systemImage: "checkmark.circle").padding(12).background(
            Ink.active, in: RoundedRectangle(cornerRadius: 10)
          ).foregroundStyle(Ink.cyan).padding()
        }
      }
      .sheet(
        isPresented: $store.palette,
        onDismiss: {
          if let action = store.afterPalette {
            store.afterPalette = nil
            store.workspace = action
          }
        }
      ) {
        Palette().environmentObject(store).foregroundStyle(Ink.text)
      }
      .sheet(isPresented: $showProfile) {
        ProfileEditor(draft: profile) { saved in
          profile = saved
          store.toast("Profil enregistré")
        }
      }
      .task {
        do {
          profile = try await Task.detached { try LocalProfile.read() }.value
          profileReady = true
        } catch { store.failure = "Lecture du profil impossible. " + error.localizedDescription }
      }
      .sheet(item: $store.workspace) { action in Workspace(action: action).environmentObject(store)
      }
      .onReceive(NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification))
    { _ in NoteSession.drain() }
      .onAppear { if store.snapshot == nil { store.refresh() } }
      .onReceive(
        NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.didWakeNotification)
      ) { _ in
        if refreshWake && DisplayDefaults.refreshDelay(interval, failed: false) != nil {
          if phase == .active && NSApp.isActive {
            store.refreshVisible()
          } else {
            wakePending = true
          }
        }
      }
      .task(id: "\(interval)-\(phase)") {
        guard phase == .active, DisplayDefaults.refreshDelay(interval, failed: false) != nil else {
          return
        }
        if wakePending && refreshWake {
          wakePending = false
          store.refreshVisible()
        }
        while !Task.isCancelled {
          do {
            try await Task.sleep(
              nanoseconds: UInt64(
                DisplayDefaults.refreshDelay(interval, failed: store.failure != nil) ?? 300)
                * 1_000_000_000)
          } catch {
            return
          }
          if NSApp.isActive && !Task.isCancelled { store.refreshVisible() }
        }
      }
  }
}
@main struct SignatureApp: App {
  @StateObject private var store = Store()
  var body: some Scene {
    Window("Eclipse", id: "signature") {
      Root().environmentObject(store).preferredColorScheme(.dark)
    }.defaultSize(width: 1120, height: 770).windowToolbarStyle(.unifiedCompact)
      .commands { CommandGroup(replacing: .newItem) {} }
  }
}
