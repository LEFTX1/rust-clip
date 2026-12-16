use super::*;
use clip_store::MediaTag;

pub(super) fn menu_label(key: Key) -> &'static str {
    match key {
        Key::Accounts => "账号",
        Key::Pinned => "置顶",
        Key::Media => "图片与文件",
        Key::Vault => "保险箱",
        Key::Snippets => "模板",
        Key::Picture => "图片",
        Key::Files => "文件",
        Key::Document => "文档",
        Key::Pdf => "PDF",
        Key::Sheet => "表格",
        Key::Slides => "演示",
        Key::Video => "视频",
        Key::Audio => "音频",
        Key::Archive => "压缩包",
        Key::Code => "代码",
        Key::Other => "其他",
        Key::Search => "搜索",
        Key::Pin => "钉住浮窗",
        Key::Theme => "切换主题",
        Key::More => "菜单设置",
        Key::Settings => "设置",
    }
}
pub(super) fn category(key: Key) -> MediaTag {
    match key {
        Key::Picture => MediaTag::Picture,
        Key::Document => MediaTag::Document,
        Key::Pdf => MediaTag::Pdf,
        Key::Sheet => MediaTag::Sheet,
        Key::Slides => MediaTag::Slides,
        Key::Video => MediaTag::Video,
        Key::Audio => MediaTag::Audio,
        Key::Archive => MediaTag::Archive,
        Key::Code => MediaTag::Code,
        _ => MediaTag::Other,
    }
}
impl ClipboardPopup {
    pub(super) fn menu_tabs(&self) -> Vec<ActiveTab> {
        let mut tabs: Vec<ActiveTab> = std::iter::once(ActiveTab::All)
            .chain(
                self.menu
                    .main
                    .iter()
                    .copied()
                    .filter(|key| *key != Key::Snippets || !self.snippets.is_empty())
                    .map(ActiveTab::from_key),
            )
            .collect();
        if self.active_tab == ActiveTab::Accounts && !tabs.contains(&ActiveTab::Accounts) {
            tabs.push(ActiveTab::Accounts);
        }
        tabs
    }

    pub(super) fn render_media_filters(
        &self,
        window_width: f32,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let count = self.menu.filters.len() + 1;
        let cols = if count <= 6 { count } else { count.div_ceil(2) };
        let width = ((window_width - 30.) - (cols - 1) as f32 * 5.) / cols as f32;
        div()
            .flex()
            .flex_row()
            .flex_wrap()
            .px(px(13.))
            .pb(px(9.))
            .gap(px(5.))
            .flex_shrink_0()
            .children(
                std::iter::once(None)
                    .chain(self.menu.filters.iter().copied().map(Some))
                    .map(|key| {
                        let label = key.map_or("全部", menu_label);
                        let active = self.media_filter == key;
                        div()
                            .id(SharedString::from(format!("facet-{label}")))
                            .role(gpui::Role::Button)
                            .aria_label(label)
                            .h(px(24.))
                            .w(px(width.min(88.)))
                            .rounded(px(6.))
                            .cursor_pointer()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(11.5))
                            .border_1()
                            .border_color(if active {
                                theme.border_accent
                            } else {
                                theme.border
                            })
                            .text_color(if active {
                                theme.accent
                            } else {
                                theme.text_secondary
                            })
                            .bg(if active {
                                theme.accent_soft
                            } else {
                                theme.card_bg
                            })
                            .hover(move |s| {
                                s.bg(if active {
                                    theme.accent_soft
                                } else {
                                    theme.card_hover
                                })
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if this.media_filter != key {
                                    this.media_filter = key;
                                    this.selected_idx = 0;
                                    this.expanded = None;
                                    this.view_gen = this.view_gen.wrapping_add(1);
                                    this.refresh_list_with_cx(cx);
                                    cx.notify();
                                }
                            }))
                            .child(label)
                    }),
            )
    }

    fn change_menu(&mut self, change: impl FnOnce(&mut MenuLayout), cx: &mut Context<Self>) {
        let mut candidate = self.menu.clone();
        change(&mut candidate);
        if candidate == self.menu {
            return;
        }
        if candidate.save(self.engine.data_dir()).is_err() {
            self.set_toast("无法保存菜单，请检查数据目录", true, cx);
            return;
        }
        self.menu = candidate;
        let hidden = !self.menu_tabs().contains(&self.active_tab);
        if hidden {
            self.active_tab = ActiveTab::All
        }
        if hidden
            || self
                .media_filter
                .is_some_and(|k| !self.menu.filters.contains(&k))
        {
            self.media_filter = None;
            self.selected_idx = 0;
            self.expanded = None;
            self.refresh_list_with_cx(cx);
        }
        cx.notify();
    }

    pub(super) fn render_editor(
        &self,
        part: Section,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let has_templates = !self.snippets.is_empty();
        let visible = |k: &Key| has_templates || *k != Key::Snippets;
        let shown: Vec<_> = self
            .menu
            .get(part)
            .iter()
            .copied()
            .filter(visible)
            .collect();
        let hidden: Vec<_> = part
            .candidates()
            .iter()
            .copied()
            .filter(visible)
            .filter(|k| !shown.contains(k))
            .collect();
        let full = shown.len() == part.capacity();
        let note = match part {
            Section::Main => "「全部」固定在首位，另可添加 4 项。下方分类也可直接加入。",
            Section::Filters => "显示在「图片与文件」下。移除只隐藏标签，保留全部历史。",
            Section::Tools => "「菜单设置」可以移动，不能移除。关闭按钮始终可用。",
        };
        let action = |id: String, text: &'static str| {
            div()
                .id(SharedString::from(id))
                .cursor_pointer()
                .h(px(24.))
                .px(px(7.))
                .rounded(px(6.))
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(11.5))
                .text_color(theme.text_secondary)
                .hover(move |s| s.bg(theme.pill_active).text_color(theme.accent))
                .child(text)
        };
        div()
            .flex_1()
            .w_full()
            .flex()
            .flex_col()
            .px(px(14.))
            .py(px(10.))
            .gap(px(9.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(14.))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .child("菜单设置"),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(5.))
                            .child(
                                action("menu-reset".into(), "恢复默认").on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        this.change_menu(|m| m.reset(part), cx);
                                    },
                                )),
                            )
                            .child(
                                action("menu-done".into(), "完成")
                                    .bg(theme.accent_soft)
                                    .text_color(theme.accent)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.settings_open = false;
                                        this.more_open = false;
                                        this.editor = None;
                                        this.view_gen = this.view_gen.wrapping_add(1);
                                        cx.notify();
                                    })),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap(px(4.))
                    .rounded(px(9.))
                    .p(px(3.))
                    .bg(theme.track_bg)
                    .children(
                        [
                            (Section::Main, "主菜单"),
                            (Section::Filters, "分类标签"),
                            (Section::Tools, "工具栏"),
                        ]
                        .into_iter()
                        .map(|(section, label)| {
                            let active = part == section;
                            action(format!("menu-section-{label}"), label)
                                .flex_1()
                                .h(px(26.))
                                .bg(if active { theme.card_selected } else { rgba(0) })
                                .text_color(if active {
                                    theme.accent
                                } else {
                                    theme.text_secondary
                                })
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.editor = Some(section);
                                    cx.notify()
                                }))
                        }),
                    ),
            )
            .child(
                div()
                    .text_size(px(10.5))
                    .text_color(theme.text_muted)
                    .child(note),
            )
            .child(
                div()
                    .id(SharedString::from(format!("editor-scroll-{part:?}")))
                    .flex_1()
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .gap(px(5.))
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(theme.text_secondary)
                            .child(format!("已显示    {} / {}", shown.len(), part.capacity())),
                    )
                    .children(shown.iter().copied().enumerate().map(|(idx, key)| {
                        div()
                            .flex()
                            .flex_shrink_0()
                            .h(px(34.))
                            .px(px(9.))
                            .gap(px(4.))
                            .items_center()
                            .rounded(px(7.))
                            .bg(theme.card_bg)
                            .child(
                                div()
                                    .font_family("Consolas")
                                    .w(px(24.))
                                    .text_size(px(11.))
                                    .text_color(theme.text_muted)
                                    .child(format!("{:02}", idx + 1)),
                            )
                            .child(div().flex_1().text_size(px(12.)).child(menu_label(key)))
                            .when(idx > 0, |v| {
                                v.child(action(format!("up-{key:?}"), "上移").on_click(
                                    cx.listener(move |this, _, _, cx| {
                                        this.change_menu(
                                            |m| m.shift(part, key, false, has_templates),
                                            cx,
                                        );
                                    }),
                                ))
                            })
                            .when(idx + 1 < shown.len(), |v| {
                                v.child(action(format!("down-{key:?}"), "下移").on_click(
                                    cx.listener(move |this, _, _, cx| {
                                        this.change_menu(
                                            |m| m.shift(part, key, true, has_templates),
                                            cx,
                                        );
                                    }),
                                ))
                            })
                            .when(key != Key::More, |v| {
                                v.child(action(format!("hide-{key:?}"), "隐藏").on_click(
                                    cx.listener(move |this, _, _, cx| {
                                        this.change_menu(
                                            |m| {
                                                m.toggle(part, key, has_templates);
                                            },
                                            cx,
                                        );
                                    }),
                                ))
                            })
                    }))
                    .when(!hidden.is_empty(), |v| {
                        v.child(
                            div()
                                .mt(px(5.))
                                .text_size(px(11.))
                                .text_color(theme.text_secondary)
                                .child(if full {
                                    "已达上限，隐藏一项后即可添加"
                                } else {
                                    "点按添加"
                                }),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .gap(px(6.))
                                .flex_shrink_0()
                                .children(hidden.iter().copied().map(|key| {
                                    div()
                                        .id(SharedString::from(format!("add-{key:?}")))
                                        .rounded(px(7.))
                                        .px(px(10.))
                                        .py(px(5.))
                                        .text_size(px(11.5))
                                        .bg(if full {
                                            theme.card_bg
                                        } else {
                                            theme.accent_soft
                                        })
                                        .text_color(if full {
                                            theme.text_muted
                                        } else {
                                            theme.accent
                                        })
                                        .when(!full, |v| {
                                            v.cursor_pointer()
                                                .hover(move |s| s.bg(theme.card_hover))
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.change_menu(
                                                        |m| {
                                                            m.toggle(part, key, has_templates);
                                                        },
                                                        cx,
                                                    );
                                                }))
                                        })
                                        .child(format!("＋ {}", menu_label(key)))
                                })),
                        )
                    }),
            )
            .into_any_element()
    }
}
