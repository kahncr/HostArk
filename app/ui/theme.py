"""Professional, restrained dark-theme QSS stylesheet and HiDPI vector style helpers.

No gradients, glassmorphism, animations, or visual clutter — focused on crisp
border contrast, uniform control sizing, visible vector checkmarks, and clean
Windows/macOS high-DPI typography.
"""

from __future__ import annotations

import sys
from pathlib import Path

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPainterPath, QPalette, QPen
from PySide6.QtWidgets import (
    QApplication,
    QProxyStyle,
    QStyle,
    QStyleFactory,
    QStyleOption,
    QWidget,
)


def _platform_ui_font_stack() -> str:
    if sys.platform == "darwin":
        return '"-apple-system", "SF Pro Text", "Helvetica Neue", sans-serif'
    if sys.platform == "win32":
        return '"Segoe UI", "Inter", sans-serif'
    return '"Inter", "Ubuntu", "Noto Sans", "DejaVu Sans", sans-serif'


def _platform_mono_font_stack() -> str:
    if sys.platform == "darwin":
        return '"SF Mono", "Menlo", "Monaco", monospace'
    if sys.platform == "win32":
        return '"Cascadia Mono", "Consolas", "Courier New", monospace'
    return '"JetBrains Mono", "DejaVu Sans Mono", "Liberation Mono", monospace'


def get_monospace_font(pixel_size: int = 12) -> QFont:
    """Return a crisp, cross-platform monospace QFont sized in logical pixels."""
    if sys.platform == "darwin":
        families = ["SF Mono", "Menlo", "Monaco"]
    elif sys.platform == "win32":
        families = ["Cascadia Mono", "Consolas", "Courier New"]
    else:
        families = ["JetBrains Mono", "DejaVu Sans Mono", "Liberation Mono"]
    font = QFont()
    font.setFamilies(families)
    font.setStyleHint(QFont.StyleHint.Monospace)
    font.setFixedPitch(True)
    font.setPixelSize(pixel_size)
    return font


class DesktopConsoleStyle(QProxyStyle):
    """HiDPI-sharp vector primitives for checkboxes and combo/spinbox chevrons."""

    def __init__(self, base_style: QStyle | None = None) -> None:
        super().__init__(base_style or QStyleFactory.create("Fusion"))

    def pixelMetric(
        self,
        metric: QStyle.PixelMetric,
        option: QStyleOption | None = None,
        widget: QWidget | None = None,
    ) -> int:
        if metric in (QStyle.PixelMetric.PM_IndicatorWidth, QStyle.PixelMetric.PM_IndicatorHeight):
            return 16
        return super().pixelMetric(metric, option, widget)

    def drawPrimitive(
        self,
        element: QStyle.PrimitiveElement,
        option: QStyleOption,
        painter: QPainter,
        widget: QWidget | None = None,
    ) -> None:
        if element in (
            QStyle.PrimitiveElement.PE_IndicatorCheckBox,
            QStyle.PrimitiveElement.PE_IndicatorItemViewItemCheck,
        ):
            self._draw_checkbox(option, painter, centered=(element == QStyle.PrimitiveElement.PE_IndicatorItemViewItemCheck))
            return

        if element in (
            QStyle.PrimitiveElement.PE_IndicatorArrowDown,
            QStyle.PrimitiveElement.PE_IndicatorSpinDown,
        ):
            self._draw_chevron(option, painter, up=False, small=(element == QStyle.PrimitiveElement.PE_IndicatorSpinDown))
            return

        if element in (
            QStyle.PrimitiveElement.PE_IndicatorArrowUp,
            QStyle.PrimitiveElement.PE_IndicatorSpinUp,
        ):
            self._draw_chevron(option, painter, up=True, small=(element == QStyle.PrimitiveElement.PE_IndicatorSpinUp))
            return

        super().drawPrimitive(element, option, painter, widget)

    @staticmethod
    def _draw_checkbox(option: QStyleOption, painter: QPainter, *, centered: bool) -> None:
        state = option.state
        enabled = bool(state & QStyle.StateFlag.State_Enabled)
        checked = bool(state & QStyle.StateFlag.State_On)
        indeterminate = bool(state & QStyle.StateFlag.State_NoChange)
        hovered = bool(state & QStyle.StateFlag.State_MouseOver)

        size = 15.0
        rect = QRectF(option.rect)
        if centered:
            left = rect.center().x() - size / 2.0
        else:
            left = rect.left() + max(0.0, (rect.width() - size) / 2.0)
        top = rect.center().y() - size / 2.0
        box = QRectF(round(left) + 0.5, round(top) + 0.5, size - 1.0, size - 1.0)

        if checked or indeterminate:
            if not enabled:
                fill = QColor("#1A3154")
                border = QColor("#2B4873")
                mark = QColor("#8CA0BD")
            elif hovered:
                fill = QColor("#388BFD")
                border = QColor("#58A6FF")
                mark = QColor("#FFFFFF")
            else:
                fill = QColor("#1F6FEB")
                border = QColor("#388BFD")
                mark = QColor("#FFFFFF")
        else:
            mark = QColor("#FFFFFF")
            if not enabled:
                fill = QColor("#131720")
                border = QColor("#2B323C")
            elif hovered:
                fill = QColor("#161B22")
                border = QColor("#8B949E")
            else:
                fill = QColor("#0D1117")
                border = QColor("#5A6574")

        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setPen(QPen(border, 1.1))
        painter.setBrush(fill)
        painter.drawRoundedRect(box, 3.0, 3.0)

        if checked:
            path = QPainterPath()
            path.moveTo(box.left() + box.width() * 0.22, box.top() + box.height() * 0.52)
            path.lineTo(box.left() + box.width() * 0.43, box.top() + box.height() * 0.74)
            path.lineTo(box.left() + box.width() * 0.80, box.top() + box.height() * 0.28)
            pen = QPen(mark, 1.85, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
            painter.setPen(pen)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawPath(path)
        elif indeterminate:
            y = box.center().y()
            pen = QPen(mark, 1.85, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
            painter.setPen(pen)
            painter.drawLine(QPointF(box.left() + 3.0, y), QPointF(box.right() - 3.0, y))

        painter.restore()

    @staticmethod
    def _draw_chevron(option: QStyleOption, painter: QPainter, *, up: bool, small: bool) -> None:
        state = option.state
        enabled = bool(state & QStyle.StateFlag.State_Enabled)
        hovered = bool(state & QStyle.StateFlag.State_MouseOver)

        if not enabled:
            color = QColor("#484F58")
        elif hovered:
            color = QColor("#E6EDF3")
        else:
            color = QColor("#9BA6B4")

        rect = QRectF(option.rect)
        cx = rect.center().x()
        cy = rect.center().y()
        half_w = 3.0 if small else 3.8
        half_h = 1.6 if small else 2.2

        path = QPainterPath()
        if up:
            path.moveTo(cx - half_w, cy + half_h)
            path.lineTo(cx, cy - half_h)
            path.lineTo(cx + half_w, cy + half_h)
        else:
            path.moveTo(cx - half_w, cy - half_h)
            path.lineTo(cx, cy + half_h)
            path.lineTo(cx + half_w, cy - half_h)

        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        pen = QPen(color, 1.5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
        painter.setPen(pen)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawPath(path)
        painter.restore()


def build_dark_stylesheet() -> str:
    """Build the dark-theme stylesheet with platform-native typography."""
    ui_fonts = _platform_ui_font_stack()
    mono_fonts = _platform_mono_font_stack()
    return f"""
QWidget {{
    background-color: #0F1117;
    color: #E6EDF3;
    font-family: {ui_fonts};
    font-size: 13px;
}}

QMainWindow, QDialog {{
    background-color: #0F1117;
}}

QFrame#panel, QGroupBox {{
    background-color: #151A22;
    border: 1px solid #303947;
    border-radius: 4px;
}}

QGroupBox {{
    margin-top: 12px;
    padding: 14px 12px 10px 12px;
    font-weight: 600;
    color: #D0D7DE;
}}

QGroupBox::title {{
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 10px;
    padding: 0 5px;
    background-color: #0F1117;
}}

QFrame#kpiCell {{
    background-color: #151A22;
    border: 1px solid #303947;
    border-radius: 4px;
}}

QLabel#kpiLabel {{
    color: #8B949E;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.3px;
    background-color: transparent;
}}

QLabel#kpiValue {{
    color: #F0F6FC;
    font-size: 16px;
    font-weight: 700;
    background-color: transparent;
}}

QLabel#kpiValueSuccess {{
    color: #3FB950;
    font-size: 16px;
    font-weight: 700;
    background-color: transparent;
}}

QLabel#kpiValueError {{
    color: #F85149;
    font-size: 16px;
    font-weight: 700;
    background-color: transparent;
}}

QLabel#statusBadgeOk {{
    background-color: #12261E;
    color: #3FB950;
    border: 1px solid #2EA043;
    border-radius: 4px;
    padding: 4px 10px;
    font-weight: 600;
    font-size: 12px;
    min-height: 20px;
}}

QLabel#statusBadgeWarn {{
    background-color: #271E11;
    color: #E3B341;
    border: 1px solid #B07C14;
    border-radius: 4px;
    padding: 4px 10px;
    font-weight: 600;
    font-size: 12px;
    min-height: 20px;
}}

QLabel#statusBadgeOffline {{
    background-color: #1B212B;
    color: #9BA4B0;
    border: 1px solid #3A4454;
    border-radius: 4px;
    padding: 4px 10px;
    font-weight: 600;
    font-size: 12px;
    min-height: 20px;
}}

QLabel#fullBackupWarnBanner {{
    background-color: #271E11;
    color: #F0C674;
    border: 1px solid #B07C14;
    border-radius: 4px;
    padding: 6px 10px;
    font-size: 12px;
    font-weight: 500;
}}

QLabel#sectionTitle {{
    color: #D0D7DE;
    font-size: 12px;
    font-weight: 600;
    background-color: transparent;
}}

QLabel#mutedLabel {{
    color: #8B949E;
    font-size: 12px;
    background-color: transparent;
}}

QLabel#tableEmptyState {{
    color: #8B949E;
    font-size: 13px;
    background-color: transparent;
    padding: 12px 24px;
}}

QPushButton {{
    background-color: #212730;
    color: #E6EDF3;
    border: 1px solid #3D4756;
    border-radius: 4px;
    padding: 4px 12px;
    font-weight: 500;
    min-height: 22px;
}}

QPushButton:hover {{
    background-color: #2B3340;
    border-color: #586578;
}}

QPushButton:pressed {{
    background-color: #1A2029;
}}

QPushButton:focus {{
    border-color: #388BFD;
}}

QPushButton:disabled {{
    background-color: #151A22;
    color: #5A6470;
    border-color: #272E3A;
}}

QPushButton#subtleBtn {{
    background-color: #1A2029;
    color: #C9D1D9;
    border: 1px solid #353E4C;
    border-radius: 4px;
    padding: 3px 10px;
    font-size: 12px;
    font-weight: 500;
    min-height: 18px;
}}

QPushButton#subtleBtn:hover {{
    background-color: #242C38;
    border-color: #525E70;
    color: #F0F6FC;
}}

QPushButton#primaryBtn {{
    background-color: #1F6FEB;
    color: #FFFFFF;
    border: 1px solid #388BFD;
    font-weight: 600;
}}

QPushButton#primaryBtn:hover {{
    background-color: #3081F7;
    border-color: #58A6FF;
}}

QPushButton#primaryBtn:pressed {{
    background-color: #195CC6;
}}

QPushButton#primaryBtn:disabled {{
    background-color: #162B4D;
    color: #6B7B93;
    border-color: #223E6E;
}}

QPushButton#dangerBtn {{
    background-color: #8E1F25;
    color: #FFFFFF;
    border: 1px solid #DA3633;
    font-weight: 600;
}}

QPushButton#dangerBtn:hover {{
    background-color: #B62324;
    border-color: #F85149;
}}

QPushButton#dangerBtn:disabled {{
    background-color: #29171A;
    color: #7D5558;
    border-color: #462326;
}}

QPushButton#warnBtn {{
    background-color: #3B2B10;
    color: #F0C674;
    border: 1px solid #B07C14;
    font-weight: 600;
}}

QPushButton#warnBtn:hover {{
    background-color: #4E3915;
    border-color: #D29922;
}}

QPushButton#warnBtn:disabled {{
    background-color: #1C1A16;
    color: #6E6659;
    border-color: #2E2B25;
}}

QLineEdit, QComboBox, QSpinBox, QPlainTextEdit, QTextEdit {{
    background-color: #0D1117;
    color: #E6EDF3;
    border: 1px solid #394250;
    border-radius: 4px;
    padding: 4px 8px;
    selection-background-color: #1F6FEB;
    selection-color: #FFFFFF;
}}

QLineEdit, QComboBox, QSpinBox {{
    min-height: 22px;
}}

QLineEdit:hover, QComboBox:hover, QSpinBox:hover {{
    border-color: #525E70;
}}

QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QPlainTextEdit:focus, QTextEdit:focus {{
    border-color: #388BFD;
}}

QLineEdit:read-only {{
    background-color: #121720;
    color: #C9D1D9;
    border-color: #2E3644;
}}

QLineEdit:disabled, QComboBox:disabled, QSpinBox:disabled {{
    background-color: #12161E;
    color: #656E7A;
    border-color: #262D38;
}}

QComboBox QAbstractItemView {{
    background-color: #151A22;
    color: #E6EDF3;
    border: 1px solid #3D4756;
    outline: 0;
    padding: 2px;
    selection-background-color: #1F6FEB;
    selection-color: #FFFFFF;
}}

QSpinBox {{
    min-width: 56px;
}}

QCheckBox {{
    spacing: 7px;
    color: #E6EDF3;
    background-color: transparent;
}}

QCheckBox:disabled {{
    color: #656E7A;
}}

QTableWidget {{
    background-color: #0D1117;
    alternate-background-color: #121720;
    gridline-color: #252C36;
    border: 1px solid #303947;
    border-radius: 4px;
    selection-background-color: #1C3558;
    selection-color: #F0F6FC;
    outline: 0;
}}

QTableWidget::item {{
    padding: 3px 8px;
}}

QTableWidget::item:selected {{
    background-color: #1C3558;
    color: #F0F6FC;
}}

QHeaderView::section {{
    background-color: #171D26;
    color: #9BA6B4;
    padding: 6px 8px;
    border: none;
    border-right: 1px solid #262E3A;
    border-bottom: 1px solid #333D4B;
    font-weight: 600;
    font-size: 12px;
}}

QHeaderView::section:last {{
    border-right: none;
}}

QProgressBar {{
    background-color: #1A2029;
    border: 1px solid #36404F;
    border-radius: 3px;
    text-align: center;
    color: #E6EDF3;
    font-size: 11px;
    font-weight: 600;
    min-height: 18px;
}}

QProgressBar#tableProgress {{
    margin: 4px 6px;
    min-height: 16px;
    max-height: 20px;
}}

QProgressBar::chunk {{
    background-color: #1F6FEB;
    border-radius: 2px;
}}

QPlainTextEdit#logView {{
    background-color: #0B0E14;
    color: #C9D1D9;
    border: 1px solid #303947;
    border-radius: 4px;
    padding: 4px 6px;
    font-family: {mono_fonts};
    font-size: 12px;
}}

QTextEdit#monoOutput {{
    background-color: #0B0E14;
    color: #C9D1D9;
    border: 1px solid #303947;
    border-radius: 4px;
    font-family: {mono_fonts};
    font-size: 12px;
}}

QSplitter::handle {{
    background-color: #262E3A;
    height: 4px;
}}

QSplitter::handle:hover {{
    background-color: #388BFD;
}}

QScrollBar:vertical {{
    background-color: #0F1117;
    width: 10px;
    margin: 0;
}}

QScrollBar::handle:vertical {{
    background-color: #36404F;
    min-height: 24px;
    border-radius: 3px;
}}

QScrollBar::handle:vertical:hover {{
    background-color: #525E70;
}}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
    background: none;
    height: 0;
}}

QScrollBar:horizontal {{
    background-color: #0F1117;
    height: 10px;
    margin: 0;
}}

QScrollBar::handle:horizontal {{
    background-color: #36404F;
    min-width: 24px;
    border-radius: 3px;
}}

QScrollBar::handle:horizontal:hover {{
    background-color: #525E70;
}}

QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal,
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {{
    background: none;
    width: 0;
}}

QStatusBar {{
    background-color: #151A22;
    color: #9BA6B4;
    border-top: 1px solid #303947;
    padding: 2px 8px;
    min-height: 22px;
    font-size: 12px;
}}

QStatusBar::item {{
    border: none;
}}

QToolTip {{
    background-color: #1C222D;
    color: #E6EDF3;
    border: 1px solid #485466;
    padding: 4px 6px;
    font-size: 12px;
}}
"""


DARK_STYLESHEET = build_dark_stylesheet()


def _build_dark_palette() -> QPalette:
    palette = QPalette()
    palette.setColor(QPalette.ColorRole.Window, QColor("#0F1117"))
    palette.setColor(QPalette.ColorRole.WindowText, QColor("#E6EDF3"))
    palette.setColor(QPalette.ColorRole.Base, QColor("#0D1117"))
    palette.setColor(QPalette.ColorRole.AlternateBase, QColor("#121720"))
    palette.setColor(QPalette.ColorRole.Text, QColor("#E6EDF3"))
    palette.setColor(QPalette.ColorRole.Button, QColor("#212730"))
    palette.setColor(QPalette.ColorRole.ButtonText, QColor("#E6EDF3"))
    palette.setColor(QPalette.ColorRole.Highlight, QColor("#1F6FEB"))
    palette.setColor(QPalette.ColorRole.HighlightedText, QColor("#FFFFFF"))
    palette.setColor(QPalette.ColorRole.PlaceholderText, QColor("#6E7681"))
    palette.setColor(QPalette.ColorRole.ToolTipBase, QColor("#1C222D"))
    palette.setColor(QPalette.ColorRole.ToolTipText, QColor("#E6EDF3"))
    return palette


def get_app_icon() -> QIcon:
    """Load the bundled HostArk application icon (works from source and PyInstaller bundles)."""
    candidates: list[Path] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(Path(meipass) / "app" / "ui" / "assets" / "hostark.png")
    candidates.append(Path(__file__).resolve().parent / "assets" / "hostark.png")
    for candidate in candidates:
        if candidate.is_file():
            icon = QIcon(str(candidate))
            if not icon.isNull():
                return icon
    return QIcon()


def apply_app_theme(app: QApplication) -> None:
    """Apply the HiDPI vector console style, dark palette, window icon, and QSS stylesheet."""
    app.setStyle(DesktopConsoleStyle())
    app.setPalette(_build_dark_palette())
    icon = get_app_icon()
    if not icon.isNull():
        app.setWindowIcon(icon)
    app.setStyleSheet(DARK_STYLESHEET)
