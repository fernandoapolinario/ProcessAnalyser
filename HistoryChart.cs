using System.Windows;
using System.Windows.Media;

namespace ProcessAnalyser;

/// <summary>Gráfico de área de 0 a 100% com os últimos 60 segundos.</summary>
public sealed class HistoryChart : FrameworkElement
{
    private const int Capacity = 60;
    private static readonly Pen GridPen = Frozen(new Pen(new SolidColorBrush(Color.FromArgb(40, 255, 255, 255)), 1));

    private IReadOnlyList<double> _values = [];
    private Color _color = Colors.DodgerBlue;

    public void Update(IReadOnlyList<double> values, Color color)
    {
        _values = values;
        _color = color;
        InvalidateVisual();
    }

    protected override void OnRender(DrawingContext dc)
    {
        double w = ActualWidth, h = ActualHeight;
        if (w <= 0 || h <= 0)
            return;

        for (var i = 0; i <= 4; i++)
            dc.DrawLine(GridPen, new Point(0, h * i / 4), new Point(w, h * i / 4));
        if (_values.Count < 2)
            return;

        var step = w / (Capacity - 1);
        var startX = w - (_values.Count - 1) * step;
        Point At(int i) => new(startX + i * step, h - Math.Clamp(_values[i], 0, 100) / 100 * h);

        StreamGeometry Build(bool area)
        {
            var geometry = new StreamGeometry();
            using (var g = geometry.Open())
            {
                g.BeginFigure(area ? new Point(startX, h) : At(0), area, area);
                for (var i = 0; i < _values.Count; i++)
                    g.LineTo(At(i), true, true);
                if (area)
                    g.LineTo(new Point(w, h), true, false);
            }
            geometry.Freeze();
            return geometry;
        }

        dc.DrawGeometry(new SolidColorBrush(Color.FromArgb(50, _color.R, _color.G, _color.B)), null, Build(true));
        dc.DrawGeometry(null, new Pen(new SolidColorBrush(_color), 2), Build(false));
    }

    private static Pen Frozen(Pen pen) { pen.Freeze(); return pen; }
}
