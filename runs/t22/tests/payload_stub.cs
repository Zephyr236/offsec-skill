// Minimal stand-in for Godzilla's C# payload.dll.
// The real LY.Equals captures HttpContext, MemoryStream and byte[]; ToString()
// then executes the request.  This stub keeps the same handshake so the
// generated shell.aspx can be exercised end-to-end under mono.
using System;
using System.IO;
using System.Text;

public class LY
{
    private MemoryStream _out;

    public override bool Equals(object obj)
    {
        if (obj is MemoryStream)
        {
            _out = (MemoryStream)obj;
        }
        else if (obj is byte[])
        {
            byte[] data = (byte[])obj;
            string cmd = Encoding.UTF8.GetString(data);
            byte[] result = Encoding.UTF8.GetBytes("OK:" + data.Length + ":" + cmd);
            if (_out != null)
            {
                _out.Write(result, 0, result.Length);
            }
        }
        return true;
    }

    public override string ToString()
    {
        return "LY-stub";
    }
}
